-- Drive the real applet supervisor with a fake clock, timers and process table.
-- Covers restart budgeting (SB-002), non-blocking launch (SB-031) and log
-- rotation (SB-003).
local ROOT="/usr/share/jive/applets/StandaloneBase"
local RUN="/tmp/standalonebase"
local noop=function()end

local function harness(behaviour,logSizes)
 local h={now=0,timers={},launches={},commands={},renames={},errors={},procs={},cmdlines={}}
 local function file(content)return {read=function()return content end,close=noop,write=function()return true end,lines=function()return function()end end}end
 local fakeio={open=function(path,mode)
  if mode=="w" then return file() end
  local exe=path:match("^"..RUN.."/([%w%-]+)%.pid$")
  if exe then return h.procs[exe] and file(h.procs[exe]) or nil end
  local pid=path:match("^/proc/(%d+)/cmdline$")
  if pid then for name,p in pairs(h.procs) do if p==pid then return file(h.cmdlines[name]) end end return nil end
  if path=="/mnt/storage/standalonebase/config.json" then return file("{}") end
 end}
 local fakeos={time=function()return math.floor(h.now/1000)end,date=os.date,getenv=function()return nil end,
  remove=noop,rename=function(a,b)h.renames[#h.renames+1]={a,b};return true end,
  execute=function(cmd)
   h.commands[#h.commands+1]=cmd
   local exe,args=cmd:match("SB_RUN_DIR=%S+ "..ROOT:gsub("%-","%%-").."/([%w%-]+) (.-) >>")
   if exe then
    h.launches[exe]=(h.launches[exe] or 0)+1
    h.cmdlines[exe]=(ROOT.."/"..exe.." "..args):gsub(" ","\0")
    local mode=behaviour[exe] or "ok"
    if mode~="crash" then
     h.procs[exe]=tostring(1000+#h.commands)
     if mode=="short" then h.deaths=h.deaths or {};h.deaths[exe]=h.now+20000 end
    end
   end
   return 0
  end}
 local function Timer(ms,fn,once)
  local t={ms=ms,fn=fn,once=once}
  function t:start()self.due=h.now+self.ms;h.timers[self]=true end
  function t:stop()h.timers[self]=nil end
  return t
 end
 local logger={info=noop,warn=noop,error=function(_,...)h.errors[#h.errors+1]=table.concat({...})end}
 local modules={
  ["loop.simple"]={class=noop},["jive.Applet"]={},
  ["jive.ui.Framework"]={constants=noop,getTicks=function()return h.now end},
  ["jive.ui.Timer"]=Timer,
  ["jive.utils.log"]={logger=function()return logger end},
  ["lfs"]={dir=function()
     local pids={};for _,p in pairs(h.procs) do pids[#pids+1]=p end
     local i=0;return function()i=i+1;return pids[i]end end,
   attributes=function(path,key)return logSizes and logSizes[path] or nil end},
  ["jive.slim.SlimServer"]={iterate=function()return function()end end},
  ["applets.StandaloneBase.Platform"]={detectJive=function()return {name="baby",port_preflight="never"} end,
   paths=function()return {root=ROOT,run=RUN,config_dir="/mnt/storage/standalonebase",
    config="/mnt/storage/standalonebase/config.json",settings_dir="/etc/squeezeplay/userpath/settings"} end,
   artworkPatchTargets=function()return {} end,packageMatches=function()return true end},
  ["applets.StandaloneBase.StorageManager"]={new=function()return {}end},
  ["applets.StandaloneBase.ServerMigration"]={migrateLiveSettings=function()return false,false end},
  ["applets.StandaloneBase.InstallerCompat"]={apply=noop},
  ["applets.StandaloneBase.HttpTrace"]={apply=noop},
  ["applets.StandaloneBase.TimeSync"]={new=function()return {start=noop}end},
  ["applets.StandaloneBase.RemoteBridge"]=function()return {init=noop,isInjecting=function()return false end}end,
  ["applets.StandaloneBase.AlarmPlayback"]={new=function()return {}end},
 }
 local env=setmetatable({io=fakeio,os=fakeos,jnt={subscribe=noop},
  require=function(name)return modules[name] or {}end},{__index=_G})
 local chunk=assert(loadfile(arg[1].."/applet/StandaloneBaseApplet.lua"))
 setfenv(chunk,env)
 local name="standalone_supervisor_test_"..tostring(h)
 chunk(name)
 h.applet=package.loaded[name]
 h.self={}
 function h.advance(ms)
  local stop=h.now+ms
  while h.now<stop do
   h.now=h.now+1000
   for exe,at in pairs(h.deaths or {}) do if h.now>=at then h.procs[exe]=nil;h.deaths[exe]=nil end end
   local due={}
   for t in pairs(h.timers) do if t.due<=h.now then due[#due+1]=t end end
   for _,t in ipairs(due) do
    if t.once then h.timers[t]=nil else t.due=h.now+t.ms end
    t.fn()
   end
  end
 end
 setmetatable(h.self,{__index=function(_,k)return h.applet[k]end})
 assert(h.applet.init(h.self)==nil)
 return h
end

-- A service that always crashes gets five quick relaunches, then one every
-- five minutes for as long as it stays down.
local h=harness({sbbase="crash"})
h.advance(3*60*1000)
local quick=h.launches.sbbase
assert(quick>=6 and quick<=7,"quick relaunch burst: "..tostring(quick))
h.advance(27*60*1000)
assert(h.launches.sbbase>=quick+5,"slow retries continue: "..tostring(h.launches.sbbase))
local gaveUp=0
for _,line in ipairs(h.errors) do if line:find("keeps failing",1,true) then gaveUp=gaveUp+1 end end
assert(gaveUp==1,"give-up logged once, got "..gaveUp)
assert(h.launches.sbproxy==1 and h.launches.sbwebserver==1,"healthy services are not relaunched")
for _,cmd in ipairs(h.commands) do assert(not cmd:find("sleep",1,true),"launch must not block: "..cmd) end

-- A manual restart from the menu clears the budget and launches immediately.
local before=h.launches.sbbase
h.applet.restartService(h.self,{name="Bootstrap service",exe="sbbase",args="--config /mnt/storage/standalonebase/config.json"})
assert(h.launches.sbbase==before+1 and h.self.failures.sbbase==0)

-- A service that dies after 20 s keeps being relaunched (never abandoned).
h=harness({sbbase="short"})
h.advance(60*60*1000)
assert(h.launches.sbbase>=12,"short-lived service relaunches: "..tostring(h.launches.sbbase))

-- Oversized RAM logs are rotated before a launch.
h=harness({},{[RUN.."/sbproxy.log"]=300*1024})
local rotated=false
for _,r in ipairs(h.renames) do if r[1]==RUN.."/sbproxy.log" and r[2]==RUN.."/sbproxy.log.1" then rotated=true end end
assert(rotated,"sbproxy.log rotated at launch")
print("supervisor: restart budget, slow retry, manual restart, non-blocking launch and log rotation passed")
