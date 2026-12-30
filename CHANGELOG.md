# Changelog

Format based on Keep a Changelog, following Semantic Versioning. Not yet deployed: the controller still runs the older tenths library.


## [1.2.0] - 2026-12-30
### Changed
- Change-only writes: a User Parameter is written only when its value changed (each write is a bus event). About 22 of 23 writes a minute were unchanged (measured 2026-12-30). A new check in `tests/test_event_set.lua` fails on 1.1.1.

## 1.1.1 (2026-12-29)
- FIX: `unisenza.lua` used `require("cjson")`, which returns `true` on the controller, so every poll failed with "attempt to index upvalue 'json'". It now uses `require("json")`. Found on the first live deploy of 1.1.0 (a 4 minute outage; fixed by re-saving the resident script, which keeps the library it loaded).
- Test mock updated to `json`.

## [1.1.0] - 2026-12-29

### Added
- `unisenza.lua` 1.1.0: `M.Event_Set(config, event)`, the body of the new "Unisenza Set" event script. One script (keyword `unisenza_set`) serves every radiator; it resolves the radiator and field from `event.dst` (`0/250/7001`, the 32-bit object id, or `Romy_Setpoint`).
- Echo guard: the resident writes the polled `_Setpoint` / `_HoldType` every 30 s, which fires the event script. A value equal to the last polled one (or to a value already sent and pending) is ignored.
- Pending hold: after a write the user's value is kept for 90 s. The resident skips writing a stale setpoint or hold over it until the gateway agrees or the time runs out, which stops the display snapping back.
- Per-device record in `storage` (`unisenza_last_<name>`), so the event script has the write data without a gateway read. Each script runs in its own Lua state, so the old `unisenza_device_cache` global was always empty in the event script.
- `Unisenza_Status` shows `STALE` after 120 s without a good poll.
- Offline radiators (`_Online = 0`) are logged and skipped.
- `tests/test_event_set.lua`: offline test of the poll, echo guard, pending hold, rounding, offline and the three `event.dst` forms (`luajit tests/test_event_set.lua`).

### Changed
- `unisenza_set.lua` 2.0.0: one script for all radiators (was one clone per radiator).
- Parameters hold real degrees C as floats (20.5), the 08d49f7 behaviour. The controller's current library stores tenths (205), so deploy the library and the Climate page together (the page no longer divides by ten).

## [1.0.0] - 2026-09-08
- Native float storage, cjson, LuaJIT FFI AES.
