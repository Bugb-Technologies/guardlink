# studio-handlers

A made-up class-studio API in external mode, small enough to read whole. It holds
three shapes in which a same-(asset, threat) claim used to answer for a place it
does not describe:

- `rooms.py`: `create_room` and `update_room` carry `@mitigates #rooms against #role`
  each, `delete_room` carries the `@exposes`, and `require_staff` in `auth.py`
  carries a `@mitigates` for the same pair. `delete_room` does not use it.
- `reports.py`: `room_report` carries `@exposes #rooms to #role` and nothing
  else in its file claims the pair; `require_staff` really does guard it.
- `schedule.py`: `publish_schedule` carries the `@exposes`, its sibling
  `my_schedule` a `@mitigates` for the pair with another control.
- `hosts.py`: `remove_host` carries the `@exposes` on the handler and the same
  control's `@mitigates` on the role check inside it.
- `share.py`: `share_room` carries both the `@exposes` and a `@mitigates` whose
  own text says it covers only part of the page.
- `bookings.py` / `notes.py`: three `@exposes #bookings to #idor`, one
  `@confirmed` beside `get_booking`.
