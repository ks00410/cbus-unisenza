--[[
  unisenza_set.lua — C-Bus / LogicMachine Event Script  "Unisenza Set"
  =====================================================================
  @version 2.0.0 (2026-12-29)

  ONE script for all radiators. Event script, keyword  unisenza_set .
  Tag every  NAME_Setpoint  and  NAME_HoldType  User Parameter object with that keyword (Finn, Garage, Mstr Bed, Romy: 8 objects,
  tags 7001 7002 7011 7012 7021 7022 7031 7032). A write from the dashboard (the Climate page spinner and mode chips) or any rule
  then reaches the gateway.

  All the logic is in the library (user.unisenza, Event_Set): echo guard, pending hold, storage records, offline handling.

  Needs the library 1.1.0 and aes.lua (LuaJIT FFI) on the controller. Deploy order: upload the libraries, update the resident
  poll script, create this event script and add the keyword, THEN use the page (see cbus-dashboard-builder mockup/CLIMATE_V2_DEPLOY.md).

  CHANGELOG:
    v2.0.0 (2026-12-29): One script for every radiator (was one clone per radiator with a RADIATOR_NAME line). Echo guard and pending
                         hold (library 1.1.0). Reads the device record from storage, not from a Lua global.
    v1.0.0 (2026-09-07): Initial release (one script per radiator).
--]]

local unisenza = require("user.unisenza")

-- Map each radiator's _CurrentTemp tag to its device name exactly as the gateway reports it. The three tags after the base are
-- _Setpoint (+1) and _HoldType (+2). Add a line when a radiator is added.
local config = {
  cbus_network = 0,
  debug_param  = "Debug",
  debug        = false,
  radiators = {
    [7000] = "Finn",
    [7010] = "Garage",
    [7020] = "Mstr Bed",
    [7030] = "Romy",
  },
}

unisenza.Event_Set(config, event)
