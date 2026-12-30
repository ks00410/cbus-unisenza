--[[
  unisenza.lua — Unisenza Plus gateway library for C-Bus / LogicMachine
  ======================================================================
  Handles AES-256-CBC encrypted JSON-over-HTTP communication with the
  local Unisenza Plus gateway (PUMG021GW).

  The Unisenza Plus system is an OEM of the Salus iT600 platform.

  @version 1.2.0 (2026-12-30)

  CHANGELOG:
    v1.2.0 (2026-12-30): Change-only writes: a User Parameter is written only when its value changed (each write is a bus event). About 22 of 23 writes a minute were unchanged.
    v1.1.1 (2026-12-29): FIX: require("cjson") returns true on the controller; use require("json") (the controller's module).
    v1.1.0 (2026-12-29): WRITE PATH FOR THE DASHBOARD. Temperatures are real degrees C (floats, e.g. 20.5) in NAME_CurrentTemp and
                         NAME_Setpoint (this is the 08d49f7 behaviour, now documented as the deployed format: the controller's
                         older copy stored tenths). New M.Event_Set(config, event): the body of the "Unisenza Set" event script
                         (keyword unisenza_set), tagged on every NAME_Setpoint and NAME_HoldType. ECHO GUARD: the resident writes
                         the polled values every 30 s, which fires the event script, so a value equal to the last polled one is
                         ignored. PENDING HOLD: after a write the user's value is kept for 90 s while the gateway catches up (the
                         resident skips writing a stale setpoint or hold over it), then the real value wins. Device records live in
                         storage (unisenza_last_<name>), not in a Lua global (each script has its own Lua state, so the old
                         unisenza_device_cache was always cold in the event script). Offline radiators are logged and skipped.
                         Resident writes Unisenza_Status "STALE" after 120 s without a good poll.
    v1.0.0 (2026-09-08): Native float storage (commit 08d49f7), cjson, FFI aes.

  Usage — resident poll (call from a thin script_resident_poll.lua)
  -----------------------------------------------------------------
    local unisenza = require("user.unisenza")
    unisenza.Resident_Poll({
      gateway_ip   = "192.168.1.59",
      gateway_euid = "001E5E090292DD94",
      cbus_network = 0,
      debug_param  = "Debug",
    })

  Usage — low-level API (for event scripts / direct control)
  ----------------------------------------------------------
    local unisenza = require("user.unisenza")
    local devices = unisenza.read_all()
    unisenza.set_temperature(device, 21.5)
    unisenza.set_hold(device, unisenza.HOLD_SCHEDULE)

  Device table fields
  -------------------
    .name       string   display name (from app)
    .uid        string   unique device ID (hex)
    .data       table    raw {DeviceType, Endpoint, UniID} — needed for writes
    .temp       number   current room temperature in °C
    .setpt      number   current heating setpoint in °C
    .hold       number   current HoldType (see HOLD_* constants)
    .online     number   1 = online, 0 = offline
    .demand     number   heating demand percentage (0–100)
    .min_sp     number   minimum allowed setpoint in °C
    .max_sp     number   maximum allowed setpoint in °C

  HoldType constants
  ------------------
    unisenza.HOLD_SCHEDULE   = 0   follow heating schedule
    unisenza.HOLD_TEMPORARY  = 1   temporary override
    unisenza.HOLD_PERMANENT  = 2   permanent hold at setpoint
    unisenza.HOLD_OFF        = 7   radiator off (frost protection)
    unisenza.HOLD_ECO        = 10  eco / setback mode
--]]

-- ═════════════════════════════════════════════════════════════════════════════
-- MODULE
-- ═════════════════════════════════════════════════════════════════════════════

local M = {}

-- ═════════════════════════════════════════════════════════════════════════════
-- CONFIGURATION DEFAULTS
-- These are used when calling the low-level API directly.
-- When calling Resident_Poll(config), values are taken from the config table.
-- ═════════════════════════════════════════════════════════════════════════════

-- IP address of the Unisenza Plus gateway on your LAN.
M.GATEWAY_IP   = "192.168.1.59"
M.GATEWAY_PORT = 80

-- EUID printed on the sticker on the gateway hardware (case-insensitive).
M.GATEWAY_EUID = "001E5E090292DD94"

-- Fixed IV used by the Unisenza Plus protocol (do not change)
local IV_HEX = "88a6b0795d85dbfce6e0b3e9a629654b"

-- ═════════════════════════════════════════════════════════════════════════════
-- HOLD TYPE CONSTANTS
-- ═════════════════════════════════════════════════════════════════════════════

M.HOLD_SCHEDULE  = 0
M.HOLD_TEMPORARY = 1
M.HOLD_PERMANENT = 2
M.HOLD_OFF       = 7
M.HOLD_ECO       = 10

M.HOLD_NAMES = {
  [0]  = "Schedule",
  [1]  = "Temp hold",
  [2]  = "Hold",
  [7]  = "Off",
  [10] = "Eco",
}

-- ═════════════════════════════════════════════════════════════════════════════
-- MODULE STATE
-- ═════════════════════════════════════════════════════════════════════════════

-- Cached AES context — created once on first use.
-- Holds the pre-expanded key schedule (60 round-key words) so keyExpand()
-- never runs more than once per controller restart, regardless of how many
-- polls or writes occur.
local _ctx = nil

-- ═════════════════════════════════════════════════════════════════════════════
-- CRYPTO HELPERS
-- ═════════════════════════════════════════════════════════════════════════════

local function get_ctx()
  if not _ctx then
    local ok, aes = pcall(require, "user.aes")
    if not ok then
      error("unisenza.lua requires aes.lua — load it as require('user.aes')", 2)
    end
    local key = aes.salus_key(M.GATEWAY_EUID)   -- MD5("Salus-"..euid)..zeros(16)
    local iv  = aes.hex2bin(IV_HEX)
    _ctx = aes.new_context(key, iv)             -- key schedule expanded here, once
  end
  return _ctx
end

-- ═════════════════════════════════════════════════════════════════════════════
-- JSON + HTTP  (module-level requires — both confirmed on 5500AC)
-- ═════════════════════════════════════════════════════════════════════════════

local json  = require("json")   -- the controller provides "json"; require("cjson") returns true (see cbus-ecowitt 1.1.1)
local http  = require("socket.http")
local ltn12 = require("ltn12")

local function gateway_request(command, body_table)
  local ctx = get_ctx()   -- cached: key schedule never re-expanded after first call

  local url     = string.format("http://%s:%d/deviceid/%s",
                                 M.GATEWAY_IP, M.GATEWAY_PORT, command)
  local payload = json.encode(body_table)
  local cipher  = ctx:encrypt(payload)

  local resp_chunks = {}
  local _, code = http.request({
    url     = url,
    method  = "POST",
    headers = {
      ["Content-Type"]   = "application/json",
      ["Content-Length"] = tostring(#cipher),
    },
    source = ltn12.source.string(cipher),
    sink   = ltn12.sink.table(resp_chunks),
  })

  if code ~= 200 then
    log("UNISENZA: HTTP error " .. tostring(code) .. " for " .. url)
    return nil
  end

  local plain = ctx:decrypt(table.concat(resp_chunks))
  return json.decode(plain)
end

-- ═════════════════════════════════════════════════════════════════════════════
-- DEVICE PARSING
-- ═════════════════════════════════════════════════════════════════════════════

local function parse_name(d)
  local ok, name_str = pcall(function()
    return d.sZDO and d.sZDO.DeviceName or nil
  end)
  if not ok or not name_str then return d.data and d.data.UniID or "unknown" end
  -- sZDO.DeviceName is itself JSON: {"deviceName":"Romy","ShortID_d":7674}
  local name = name_str:match('"deviceName"%s*:%s*"([^"]+)"')
  return name or (d.data and d.data.UniID or "unknown")
end

local function parse_device(d)
  local ther  = d.sTherS
  local scomm = d.sComm
  if not ther or not scomm then return nil end

  local raw_sp = ther.HeatingSetpoint_x100 or 0
  -- Large negative sentinels (e.g. -17.77°C) indicate frost/off mode.
  -- Fall back to PermanentHeatingSetpoint which holds the last real setpoint.
  local setpt
  if raw_sp > -1000 then
    setpt = raw_sp / 100
  else
    setpt = (scomm.PermanentHeatingSetpoint or 0) / 100
  end

  return {
    name   = parse_name(d),
    uid    = d.data and d.data.UniID or "?",
    data   = d.data,                           -- needed verbatim for writes
    temp   = (ther.LocalTemperature_x100 or 0) / 100,
    setpt  = setpt,
    hold   = scomm.HoldType or 0,
    online = (d.sZDOInfo and d.sZDOInfo.OnlineStatus_i) or 0,
    demand = ther.HeatingDemandInPtg or 0,
    min_sp = (ther.MinHeatSetpoint_x100 or  500) / 100,
    max_sp = (ther.MaxHeatSetpoint_x100 or 3000) / 100,
  }
end

-- ═════════════════════════════════════════════════════════════════════════════
-- PUBLIC READ API
-- ═════════════════════════════════════════════════════════════════════════════

--- Fetch all thermostat devices from the gateway (auto-discovered).
-- No device list configuration is required — every sTherS device found on
-- the gateway is returned.
-- @return array of device tables sorted by name, or nil on error.
function M.read_all()
  local result = gateway_request("read", { requestAttr = "readall" })
  if not result then return nil end

  local devices = {}
  for _, d in ipairs(result.id or {}) do
    local dev = parse_device(d)
    if dev then devices[#devices+1] = dev end
  end

  table.sort(devices, function(a, b) return a.name < b.name end)
  return devices
end

-- ═════════════════════════════════════════════════════════════════════════════
-- PUBLIC WRITE API
-- ═════════════════════════════════════════════════════════════════════════════

--- Set the heating setpoint and switch to permanent hold.
-- @param device   device table (must include .data field)
-- @param celsius  number  desired setpoint °C (rounded to nearest 0.5°C)
-- @return true on success, nil on error
function M.set_temperature(device, celsius)
  celsius = math.floor(celsius * 2 + 0.5) / 2
  celsius = math.max(device.min_sp, math.min(device.max_sp, celsius))

  local result = gateway_request("write", {
    requestAttr = "write",
    id = {{
      data   = device.data,
      sTherS = { SetHeatingSetpoint_x100 = math.floor(celsius * 100) },
      sComm  = { SetHoldType = M.HOLD_PERMANENT },
    }}
  })

  if result and result.status == "success" then
    device.setpt = celsius
    device.hold  = M.HOLD_PERMANENT
    return true
  end
  return nil
end

--- Set the hold type without changing the setpoint.
-- @param device     device table
-- @param hold_type  number  one of the M.HOLD_* constants
-- @return true on success, nil on error
function M.set_hold(device, hold_type)
  local result = gateway_request("write", {
    requestAttr = "write",
    id = {{
      data  = device.data,
      sComm = { SetHoldType = hold_type },
    }}
  })

  if result and result.status == "success" then
    device.hold = hold_type
    return true
  end
  return nil
end

-- ═════════════════════════════════════════════════════════════════════════════
-- RESIDENT POLL
-- Called once per sleep cycle from a thin script_resident_poll.lua script.
-- Matches the pattern used by cbus-ecowitt and other C-Bus Lua integrations.
-- ═════════════════════════════════════════════════════════════════════════════

-- Module-level state persisted between poll cycles
local _known_devices  = nil   -- nil = first run
local _missing_warned = {}

-- ═════════════════════════════════════════════════════════════════════════════
-- STORAGE (shared between the resident script and the event script: each runs in its own Lua state)
-- ═════════════════════════════════════════════════════════════════════════════

local LAST_PREFIX    = "unisenza_last_"       -- + device name: {setpt, hold, temp, online, data, min_sp, max_sp, uid, ts}
local PENDING_PREFIX = "unisenza_pending_"    -- + device name: {setpt=, hold=, expires=}
local LAST_OK_KEY    = "unisenza_last_ok"     -- os.time() of the last good poll
local PENDING_SECS   = 90                     -- how long a written value is kept while the gateway catches up
local STALE_SECS     = 120                    -- no good poll for this long = Unisenza_Status "STALE"
local SETPT_EPS      = 0.05                   -- setpoints closer than this are the same

local function st_get(key)
  if type(storage) ~= "table" or not storage.get then return nil end
  local ok, v = pcall(storage.get, key)
  return ok and v or nil
end

local function st_set(key, value)
  if type(storage) == "table" and storage.set then pcall(storage.set, key, value) end
end

local function near(a, b)
  return a ~= nil and b ~= nil and math.abs(a - b) < SETPT_EPS
end

-- The live pending record for a device, or nil. Expired records are removed.
local function get_pending(name)
  local p = st_get(PENDING_PREFIX .. name)
  if type(p) ~= "table" then return nil end
  if not p.expires or p.expires < os.time() then
    st_set(PENDING_PREFIX .. name, nil)
    return nil
  end
  return p
end

-- ═════════════════════════════════════════════════════════════════════════════
-- SHARED SAFE WRITE
-- ═════════════════════════════════════════════════════════════════════════════

-- Change-only write support (2026-12-30): a write that would not change the value is skipped. Every write is a bus event and can fire
-- event scripts, and most polled values do not change between polls.
local function sameValue(a, b)
  if a == nil or b == nil then return false end
  if a == true then a = 1 elseif a == false then a = 0 end
  if b == true then b = 1 elseif b == false then b = 0 end
  local na, nb = tonumber(a), tonumber(b)
  if na and nb then return math.abs(na - nb) < 0.0005 end
  return tostring(a) == tostring(b)
end

local function make_safe_set(net, dbg)
  return function(name, value)
    if value == nil then return end
    local okr, cur = pcall(GetUserParam, net, name)
    if okr and cur ~= nil and sameValue(cur, value) then return end
    local ok = pcall(SetUserParam, net, name, value)
    if not ok then
      local key = net .. ":" .. name
      if dbg or not _missing_warned[key] then
        log("UNISENZA: UserParam '" .. name .. "' not found on network " .. tostring(net) .. " — skipping")
        _missing_warned[key] = true
      end
    end
  end
end

local function is_debug(net, config)
  local dbg = config.debug or false
  if not dbg then
    local ok, v = pcall(GetUserParam, net, config.debug_param or "Debug")
    dbg = ok and v == true
  end
  return dbg
end

--- Single poll iteration — call this from your resident script each sleep cycle.
-- @param config table:
--   .gateway_ip    string   IP address of the gateway (overrides M.GATEWAY_IP)
--   .gateway_euid  string   EUID from gateway sticker (overrides M.GATEWAY_EUID)
--   .cbus_network  number   C-Bus network number for user params (default 0)
--   .debug_param   string   name of the boolean debug user param (default "Debug")
--   .debug         boolean  explicit debug override (default false)
function M.Resident_Poll(config)
  config = config or {}

  -- Apply config overrides
  if config.gateway_ip   then M.GATEWAY_IP   = config.gateway_ip   end
  if config.gateway_euid then M.GATEWAY_EUID = config.gateway_euid; _ctx = nil end

  local net  = config.cbus_network or 0
  local dbg  = is_debug(net, config)
  local safe_set = make_safe_set(net, dbg)

  if dbg then log("UNISENZA: polling gateway " .. M.GATEWAY_IP) end

  -- Fetch all devices
  local ok, devices = pcall(M.read_all)
  if not ok or not devices then
    local err = tostring(ok and "nil response" or devices)
    log("UNISENZA: poll failed — " .. err)
    local last_ok = st_get(LAST_OK_KEY)
    if last_ok and os.time() - last_ok > STALE_SECS then
      safe_set("Unisenza_Status", "STALE")
    else
      safe_set("Unisenza_Status", "ERROR: " .. err)
    end
    return
  end

  local now = os.time()
  local ts  = os.date("%d %b %Y %H:%M:%S")
  st_set(LAST_OK_KEY, now)

  -- First-run discovery log
  if _known_devices == nil then
    log("UNISENZA: discovered " .. #devices .. " device(s) on gateway " .. M.GATEWAY_IP)
    for _, dev in ipairs(devices) do
      log(string.format("UNISENZA:   %-16s uid=%s", dev.name, dev.uid))
    end
    _known_devices = {}
    for _, dev in ipairs(devices) do _known_devices[dev.uid] = true end
  else
    local current = {}
    for _, dev in ipairs(devices) do current[dev.uid] = dev.name end
    for uid, name in pairs(current) do
      if not _known_devices[uid] then
        log("UNISENZA: new device — " .. name .. " (" .. uid .. ")")
        _known_devices[uid] = true
      end
    end
    for uid in pairs(_known_devices) do
      if not current[uid] then
        log("UNISENZA: device gone — uid=" .. uid)
        _known_devices[uid] = nil
      end
    end
  end

  -- Write params for every discovered device
  local lines = {}
  for _, dev in ipairs(devices) do
    local name = dev.name

    -- Record what the gateway reports. The event script compares a change against this (echo guard) and takes the device
    -- table for the write from here. Written BEFORE the parameters, so an event fired by the writes below sees it.
    st_set(LAST_PREFIX .. name, {
      setpt = dev.setpt, hold = dev.hold, temp = dev.temp, online = dev.online, demand = dev.demand,
      data = dev.data, min_sp = dev.min_sp, max_sp = dev.max_sp, uid = dev.uid, ts = now,
    })

    -- A value the user just wrote stays on screen until the gateway agrees (or PENDING_SECS pass).
    local write_sp, write_hold = true, true
    local pend = get_pending(name)
    if pend then
      if pend.setpt ~= nil then
        if near(dev.setpt, pend.setpt) then pend.setpt = nil else write_sp = false end
      end
      if pend.hold ~= nil then
        if dev.hold == pend.hold then pend.hold = nil else write_hold = false end
      end
      if pend.setpt == nil and pend.hold == nil then
        st_set(PENDING_PREFIX .. name, nil)
      else
        st_set(PENDING_PREFIX .. name, pend)
      end
    end

    safe_set(name .. "_CurrentTemp", dev.temp)
    if write_sp   then safe_set(name .. "_Setpoint", dev.setpt) end
    if write_hold then safe_set(name .. "_HoldType", dev.hold)  end
    safe_set(name .. "_Demand", dev.demand)
    safe_set(name .. "_Online", dev.online)

    if dbg then
      lines[#lines+1] = string.format(
        "  %-14s  %5.1f°C → %5.1f°C  %-10s  %3d%%  %s%s",
        name, dev.temp, dev.setpt,
        M.HOLD_NAMES[dev.hold] or tostring(dev.hold),
        dev.demand,
        dev.online == 1 and "online" or "OFFLINE",
        (not write_sp or not write_hold) and "  (holding the value you set)" or ""
      )
    end
  end

  safe_set("Unisenza_Status",      "OK")
  safe_set("Unisenza_LastUpdated", ts)
  safe_set("Unisenza_DeviceCount", #devices)

  if dbg then
    log("UNISENZA: ─── " .. ts .. " (" .. #devices .. " device(s)) ───")
    for _, line in ipairs(lines) do log(line) end
  end
end

-- ═════════════════════════════════════════════════════════════════════════════
-- EVENT: "Unisenza Set" (keyword unisenza_set)
-- Tag every NAME_Setpoint and NAME_HoldType object with the keyword unisenza_set.
-- ═════════════════════════════════════════════════════════════════════════════

local APP_USER_PARAM = 250
local OBJ_BASE       = APP_USER_PARAM * 16777216       -- 4194304000: object id of user parameter tag 0

-- Default map: base tag (the _CurrentTemp tag) -> device name as the gateway reports it. Override with config.radiators.
local DEFAULT_RADIATORS = { [7000] = "Finn", [7010] = "Garage", [7020] = "Mstr Bed", [7030] = "Romy" }
local FIELD_OFFSET      = { [1] = "Setpoint", [2] = "HoldType" }

-- event.dst may be "0/250/7001", the 32-bit object id, or a tag name ("Romy_Setpoint"). Returns device name, field or nil.
local function resolve_target(radiators, dst)
  local tag
  if type(dst) == "number" then
    if dst >= OBJ_BASE then tag = dst - OBJ_BASE end
  elseif type(dst) == "string" then
    local n, app, t = dst:match("^(%d+)/(%d+)/(%d+)$")
    if n and tonumber(app) == APP_USER_PARAM then
      tag = tonumber(t)
    else
      local dev, field = dst:match("^(.*)_(%a+)$")
      if dev and (field == "Setpoint" or field == "HoldType") then return dev, field end
    end
  end
  if not tag then return nil end
  local base = tag - (tag % 10)
  local field = FIELD_OFFSET[tag % 10]
  if radiators[base] and field then return radiators[base], field end
  return nil
end

--- Body of the "Unisenza Set" event script.
-- @param config table: .radiators {[base tag]=name}, .cbus_network, .debug_param, .debug
-- @param ev     table: the event object (event.dst, event.getvalue())
function M.Event_Set(config, ev)
  config = config or {}
  local net  = config.cbus_network or 0
  local dbg  = is_debug(net, config)
  local safe_set = make_safe_set(net, dbg)
  local name, field = resolve_target(config.radiators or DEFAULT_RADIATORS, ev and ev.dst)
  if not name then
    if dbg then log("UNISENZA_SET: not a radiator setpoint or hold: " .. tostring(ev and ev.dst)) end
    return
  end

  -- the new value
  local raw
  if ev and ev.getvalue then raw = ev.getvalue() elseif ev then raw = ev.value end
  if raw == nil then
    local okp, v = pcall(GetUserParam, net, name .. "_" .. field)
    raw = okp and v or nil
  end
  local value = tonumber(raw)
  if value == nil then return end
  local key = (field == "Setpoint") and "setpt" or "hold"
  local same = function(a, b)
    if key == "setpt" then return near(a, b) end
    return a == b
  end

  local last = st_get(LAST_PREFIX .. name)
  local pend = get_pending(name)

  -- ECHO GUARD. The resident writes the polled value to this parameter every 30 s and that fires this script.
  --   1. equals a value we already sent (and are waiting for the gateway to confirm): ignore.
  --   2. no pending value for this field and it equals what the gateway last reported: ignore.
  -- A user setting it back to the polled value while a different one is pending is a real change and goes through.
  if pend and pend[key] ~= nil then
    if same(pend[key], value) then return end
  elseif last and same(last[key], value) then
    return
  end

  -- the device table for the write: the last poll record, else one read from the gateway
  local target = last and last.data and last
  if not target then
    local okr, devices = pcall(M.read_all)
    if not okr or not devices then
      log("UNISENZA_SET [" .. name .. "]: read_all failed — " .. tostring(okr and "nil response" or devices))
      return
    end
    for _, dev in ipairs(devices) do
      if dev.name == name then target = dev; break end
    end
  end
  if not target then
    log("UNISENZA_SET [" .. name .. "]: device not found on the gateway")
    return
  end
  if target.online == 0 then
    log("UNISENZA_SET [" .. name .. "]: radiator is offline, change not sent")
    return
  end

  -- device-shaped table for set_temperature / set_hold (they read .data, .min_sp, .max_sp)
  local device = { name = name, data = target.data, min_sp = target.min_sp or 5, max_sp = target.max_sp or 30,
                   setpt = target.setpt, hold = target.hold }
  local expires = os.time() + PENDING_SECS
  local newp = pend or { expires = expires }
  newp.expires = expires

  if field == "Setpoint" then
    local okw = M.set_temperature(device, value)       -- rounds to 0.5, clamps, and switches to permanent hold
    if not okw then
      log("UNISENZA_SET [" .. name .. "]: set_temperature failed")
      safe_set("Unisenza_Status", "ERROR: write to " .. name .. " failed")
      return
    end
    newp.setpt = device.setpt
    newp.hold  = M.HOLD_PERMANENT
    st_set(PENDING_PREFIX .. name, newp)
    -- show the rounded value and the hold that the write implies (both equal the pending record, so the echo guard ignores them)
    if not near(device.setpt, value) then safe_set(name .. "_Setpoint", device.setpt) end
    safe_set(name .. "_HoldType", M.HOLD_PERMANENT)
    if dbg then log("UNISENZA_SET [" .. name .. "]: setpoint " .. device.setpt .. " C, permanent hold") end
  else
    local okw = M.set_hold(device, value)
    if not okw then
      log("UNISENZA_SET [" .. name .. "]: set_hold failed")
      safe_set("Unisenza_Status", "ERROR: write to " .. name .. " failed")
      return
    end
    newp.hold = value
    st_set(PENDING_PREFIX .. name, newp)
    if dbg then log("UNISENZA_SET [" .. name .. "]: hold " .. tostring(M.HOLD_NAMES[value] or value)) end
  end
end

return M
