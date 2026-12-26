"""Actual native archiver: preservation, private permissions and hostile paths."""
from pathlib import Path
import json,os,subprocess,sys,tempfile,unittest
ROOT=Path(__file__).resolve().parents[2]
class Archive(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.build=tempfile.TemporaryDirectory();cls.exe=Path(cls.build.name)/'archive'
  main=Path(cls.build.name)/'main.c';main.write_text('#include "crash_archive.h"\nint main(void){return sb_crash_archive_run();}\n')
  subprocess.run(['cc','-std=c99','-Wall','-Wextra','-Werror','-I',str(ROOT/'native/common'),str(main),str(ROOT/'native/common/crash_archive.c'),'-o',str(cls.exe)],check=True)
 @classmethod
 def tearDownClass(cls):cls.build.cleanup()
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
  self.root=Path(self.temp.name);self.source=self.root/'root';self.source.mkdir();self.archive=self.root/'private/archive'
 def run_archive(self):
  return subprocess.run([str(self.exe)],env=os.environ|{'SB_CRASH_SOURCE_DIR':str(self.source),'SB_CRASH_ARCHIVE_DIR':str(self.archive)},capture_output=True)
 def test_reports_preserved_and_only_eligible_files_moved(self):
  values={'crashlog.Abc123':b'watchdog\n'*10000,'crashlog.XyZ987':b''}
  for name,data in values.items():(self.source/name).write_bytes(data)
  (self.source/'credentials.json').write_bytes(b'private')
  (self.source/'crashlog.link').symlink_to(self.source/'credentials.json')
  (self.source/'crashlog.directory').mkdir()
  os.mkfifo(self.source/'crashlog.fifo')
  result=self.run_archive();self.assertEqual(result.returncode,0,result.stderr)
  self.assertEqual(json.loads(result.stdout)['archived'],2)
  self.assertEqual(sorted(p.read_bytes() for p in self.archive.iterdir()),sorted(values.values()))
  self.assertTrue((self.source/'credentials.json').exists());self.assertTrue((self.source/'crashlog.link').is_symlink())
  self.assertEqual(self.archive.stat().st_mode&0o777,0o700)
  for file in self.archive.iterdir():self.assertEqual(file.stat().st_mode&0o777,0o600)
 def test_archive_directory_symlink_refused_without_source_loss(self):
  (self.source/'crashlog.Abc123').write_text('retain me')
  self.archive.parent.mkdir();elsewhere=self.root/'elsewhere';elsewhere.mkdir();self.archive.symlink_to(elsewhere,target_is_directory=True)
  result=self.run_archive();self.assertNotEqual(result.returncode,0)
  self.assertEqual((self.source/'crashlog.Abc123').read_text(),'retain me');self.assertEqual(list(elsewhere.iterdir()),[])
 def test_archive_equal_to_source_is_never_pruned(self):
  # A misconfigured archive path pointing at the source must not delete reports.
  self.source.chmod(0o700)
  for index in range(25):
   path=self.source/f'crashlog.k{index:02d}.1700000000-1-{index}.txt';path.write_text('keep');path.chmod(0o600)
  (self.source/'crashlog.new').write_text('new')
  result=subprocess.run([str(self.exe)],env=os.environ|{'SB_CRASH_SOURCE_DIR':str(self.source),'SB_CRASH_ARCHIVE_DIR':str(self.source)},capture_output=True)
  self.assertNotEqual(result.returncode,0)
  self.assertEqual(len(list(self.source.glob('crashlog.k*.txt'))),25)
  self.assertTrue((self.source/'crashlog.new').exists())
 def test_reused_source_name_does_not_overwrite_previous_report(self):
  for value in ['first','second']:
   (self.source/'crashlog.same').write_text(value)
   result=self.run_archive();self.assertEqual(result.returncode,0,result.stderr)
  self.assertEqual(sorted(p.read_text() for p in self.archive.iterdir()),['first','second'])
 def test_retention_keeps_newest_reports(self):
  # A reboot loop must not fill flash (SB-029): at most 20 archived reports.
  for index in range(25):
   path=self.source/f'crashlog.r{index:02d}';path.write_text(f'report {index}')
   os.utime(path,(1700000000+index,1700000000+index))
  result=self.run_archive();self.assertEqual(result.returncode,0,result.stderr)
  kept=sorted(p.read_text() for p in self.archive.iterdir())
  self.assertEqual(kept,sorted(f'report {index}' for index in range(5,25)))
 def test_report_larger_than_cap_is_not_archived(self):
  # One report must not exceed the 8 MiB sbdata budget on its own.
  big=self.source/'crashlog.huge';big.write_bytes(b'x'*(9*1024*1024))
  result=self.run_archive();self.assertNotEqual(result.returncode,0)
  self.assertTrue(big.exists())
  self.assertLessEqual(sum(p.stat().st_size for p in self.archive.iterdir()) if self.archive.exists() else 0,8*1024*1024)
 def test_existing_oversized_archive_is_fully_pruned(self):
  # Archives from older releases may hold hundreds of reports; all are considered.
  self.archive.mkdir(parents=True,mode=0o700);self.archive.chmod(0o700)
  for index in range(300):
   path=self.archive/f'crashlog.old{index:03d}.1700000000-1-{index}.txt';path.write_text(f'old {index}');path.chmod(0o600)
   os.utime(path,(1700000000+index,1700000000+index))
  result=self.run_archive();self.assertEqual(result.returncode,0,result.stderr)
  kept=sorted(p.read_text() for p in self.archive.iterdir())
  self.assertEqual(kept,sorted(f'old {index}' for index in range(280,300)))
 def test_large_report_uses_bounded_memory(self):
  import resource
  (self.source/'crashlog.large').write_bytes(b'x'*(8*1024*1024))
  def limits():resource.setrlimit(resource.RLIMIT_AS,(16*1024*1024,16*1024*1024))
  result=subprocess.run([str(self.exe)],env=os.environ|{'SB_CRASH_SOURCE_DIR':str(self.source),'SB_CRASH_ARCHIVE_DIR':str(self.archive)},capture_output=True,preexec_fn=limits)
  self.assertEqual(result.returncode,0,result.stderr);self.assertFalse((self.source/'crashlog.large').exists())
if __name__=='__main__':unittest.main()
