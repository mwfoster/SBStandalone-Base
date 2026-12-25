local root=assert(arg[1])
local file=assert(io.open(root.."/applet/StandaloneBaseApplet.lua"))
local text=file:read("*a");file:close()
local code=assert(text:match("(function installerRepairMenu%b().-)function webAccessMenu"))
local items,header,latest,injecting,mode,calls,parent
local transaction={}
transaction.inspectSetup=function(path)
    parent=path
    if mode=="error" then error("unsafe test state") end
    return {state=mode,repairable=mode=="incomplete"}
end
transaction.repairSetup=function(path)
    assert(path==parent);calls=calls+1
    if mode~="incomplete" then error("state changed") end
    return {state="archived"}
end
local env={ROOT="/usr/share/jive/applets/StandaloneBase",lfs={},io={},pcall=pcall,tostring=tostring,
    require=function(name) assert(name=="applets.StandaloneBase.InstallerTransaction");return transaction end,
    Window=function(_,title)
        latest={title=title,addWidget=function() end,show=function() end,hide=function(self) self.hidden=true end}
        return latest
    end,
    Textarea=function(_,value) return value end,
    SimpleMenu=function()
        items={};return {setHeaderWidget=function(_,value) header=value end,
            addItem=function(_,item) items[#items+1]=item end}
    end}
local fn
if setfenv then fn=assert(loadstring(code));setfenv(fn,env)
else fn=assert(load(code,"installer repair menu","t",env)) end
fn() -- no _G fallback: new UI methods must work in Jive's isolated module.
local self={remoteBridge={isInjecting=function() return injecting end}}
for _,state in ipairs({"clear","busy","journaled","error"}) do
    mode=state;calls=0;injecting=false;env.installerRepairMenu(self)
    assert(#items==1 and items[1].text=="Cancel" and calls==0)
end
mode="incomplete";env.installerRepairMenu(self)
assert(#items==2 and items[1].text=="Cancel" and header:find("still uses storage"))
items[1].callback();assert(latest.hidden and calls==0)
env.installerRepairMenu(self);local repair=items[2].callback
injecting=true;repair();assert(calls==0)
injecting=false;mode="journaled";repair();assert(calls==1 and header:find("repair stopped"))
mode="incomplete";calls=0;env.installerRepairMenu(self);items[2].callback()
assert(calls==1 and header:find("setup archived"))
env.ROOT="/opt/go/config/userpath/applets/StandaloneBase"
env.installerRepairMenu(self);assert(parent=="/opt/go/config/userpath/applets")
injecting=true;latest=nil;env.installerRepairMenu(self);assert(not latest)
print("Installer repair menu: isolated imports, safe states, Cancel first, physical confirmation, recheck and platform paths passed")
