-- Offline test for unisenza.lua 1.1.0 (Resident_Poll echo/pending logic and Event_Set). Run: luajit tests/test_event_set.lua
-- Stubs: cjson, socket.http, ltn12, user.aes, log, SetUserParam/GetUserParam, storage. The "gateway" is a table the test mutates.
package.path = "./?.lua;" .. package.path
local params, store, logs, writes, gateway_writes = {}, {}, {}, {}, {}
local gw_setpt, gw_hold = 20.5, 0
local online = 1
log = function(m) logs[#logs + 1] = m end
SetUserParam = function(net, name, v) params[name] = v; writes[#writes + 1] = name .. "=" .. tostring(v) end
GetUserParam = function(net, name) return params[name] end
storage = { get = function(k) return store[k] end, set = function(k, v) store[k] = v end }
package.preload["json"] = function() return { encode = function(t) return t end, decode = function(t) return t end } end
package.preload["socket.http"] = function() return {} end
package.preload["ltn12"] = function() return {} end
package.preload["user.aes"] = function() return { salus_key = function() return "" end, hex2bin = function() return "" end,
  new_context = function() return {} end } end
local u = dofile("unisenza.lua")
-- replace the transport: read_all returns the gateway state, writes land in gateway_writes
local function dev() return { name = "Romy", uid = "u1", data = { UniID = "u1" }, temp = 19.3, setpt = gw_setpt, hold = gw_hold,
  online = online, demand = 0, min_sp = 5, max_sp = 30 } end
u.read_all = function() return { dev() } end
local orig_set_t, orig_set_h = u.set_temperature, u.set_hold
u.set_temperature = function(d, c)
  c = math.floor(c * 2 + 0.5) / 2; c = math.max(d.min_sp, math.min(d.max_sp, c))
  gateway_writes[#gateway_writes + 1] = "temp " .. c; d.setpt = c; d.hold = 2; return true
end
u.set_hold = function(d, h) gateway_writes[#gateway_writes + 1] = "hold " .. h; d.hold = h; return true end
local cfg = { radiators = { [7030] = "Romy" } }
local fails = 0
local function check(cond, msg) if not cond then fails = fails + 1; print("FAIL: " .. msg) else print("ok:   " .. msg) end end
local function ev(dst, v) return { dst = dst, getvalue = function() return v end } end
local function reset() writes = {}; gateway_writes = {} end

-- 1. poll writes the gateway values and records them
u.Resident_Poll({})
check(params.Romy_Setpoint == 20.5 and params.Romy_HoldType == 0, "poll writes setpoint 20.5 and hold 0")
check(store.unisenza_last_Romy and store.unisenza_last_Romy.setpt == 20.5, "poll stores unisenza_last_Romy")
-- 2. the echo of that write does nothing
reset(); u.Event_Set(cfg, ev("0/250/7031", 20.5))
check(#gateway_writes == 0, "echo of the polled setpoint is ignored")
reset(); u.Event_Set(cfg, ev("0/250/7032", "0"))
check(#gateway_writes == 0, "echo of the polled hold (text '0') is ignored")
-- 3. a real change goes to the gateway and sets a pending record
reset(); u.Event_Set(cfg, ev("0/250/7031", 22.3))
check(gateway_writes[1] == "temp 22.5", "22.3 is rounded to 22.5 and sent: " .. tostring(gateway_writes[1]))
check(store.unisenza_pending_Romy and store.unisenza_pending_Romy.setpt == 22.5 and store.unisenza_pending_Romy.hold == 2, "pending record holds 22.5 and hold 2")
check(params.Romy_Setpoint == 22.5 and params.Romy_HoldType == 2, "parameters show the rounded setpoint and permanent hold")
-- 4. the echo of those writes is ignored
reset(); u.Event_Set(cfg, ev("0/250/7031", 22.5)); u.Event_Set(cfg, ev("0/250/7032", 2))
check(#gateway_writes == 0, "echo of the rounded setpoint and the hold is ignored (pending)")
-- 5. a poll while the gateway still reports the old value must not overwrite the user's value
reset(); u.Resident_Poll({})
check(params.Romy_Setpoint == 22.5 and params.Romy_HoldType == 2, "stale poll does not overwrite the pending setpoint or hold")
check(store.unisenza_pending_Romy ~= nil, "pending record is kept until the gateway agrees")
-- 6. once the gateway agrees, pending clears and the poll writes
gw_setpt, gw_hold = 22.5, 2
reset(); u.Resident_Poll({})
check(store.unisenza_pending_Romy == nil, "pending record cleared when the gateway reports the new values")
check(params.Romy_Setpoint == 22.5, "poll writes the confirmed value")
-- 7. pending expires: the real value wins
gw_setpt, gw_hold = 18.0, 0
u.Event_Set(cfg, ev("0/250/7031", 25.0))
store.unisenza_pending_Romy.expires = os.time() - 1
u.Resident_Poll({})
check(params.Romy_Setpoint == 18.0 and params.Romy_HoldType == 0, "after 90 s the gateway's value wins")
-- 8. hold change
reset(); u.Event_Set(cfg, ev("0/250/7032", "10"))
check(gateway_writes[1] == "hold 10", "hold 10 (eco) is sent")
-- 9. same hold as polled is ignored; setpoint equal to the polled value is ignored
reset(); u.Resident_Poll({})
-- 10. offline radiator is logged and skipped
online = 0; u.Resident_Poll({})
reset(); u.Event_Set(cfg, ev("0/250/7031", 24.0))
check(#gateway_writes == 0, "offline radiator: nothing sent")
local found = false
for _, l in ipairs(logs) do if l:find("offline") then found = true end end
check(found, "offline radiator is logged")
online = 1
-- 11. unknown target is ignored
reset(); u.Event_Set(cfg, ev("0/250/7099", 5))
check(#gateway_writes == 0, "unknown tag ignored")
-- 12. name form and object-id form resolve too
gw_setpt, gw_hold = 20, 0; u.Resident_Poll({}); store.unisenza_pending_Romy = nil
reset(); u.Event_Set(cfg, ev("Romy_Setpoint", 21)); check(gateway_writes[1] == "temp 21", "tag name form resolves")
store.unisenza_pending_Romy = nil; gw_setpt = 20; u.Resident_Poll({})
reset(); u.Event_Set(cfg, ev(4194304000 + 7031, 23)); check(gateway_writes[1] == "temp 23", "32-bit object id form resolves")
-- change-only writes (1.2.0): two polls of an unchanged gateway write nothing the second time, except the clock and status
store.unisenza_pending_Romy = nil; gw_setpt, gw_hold = 20, 0
u.Resident_Poll({})
writes = {}
u.Resident_Poll({})
local again = {}
for _, w in ipairs(writes) do if not w:match("Updated") and not w:match("Status") and not w:match("LastOK") then again[#again + 1] = w end end
check(#again == 0, "an unchanged gateway writes no radiator values the second time (" .. #again .. ": " .. table.concat(again, ", ") .. ")")
gw_setpt = 21.5
writes = {}
u.Resident_Poll({})
local changed = false
for _, w in ipairs(writes) do if w:match("Setpoint=21.5") then changed = true end end
check(changed, "a changed set point is written (" .. table.concat(writes, ", ") .. ")")
print(fails == 0 and "ALL PASSED" or (fails .. " FAILED"))
os.exit(fails == 0 and 0 or 1)
