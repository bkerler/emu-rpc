"""Hook and breakpoint handlers for emu-rpc."""

from __future__ import annotations

from emu_rpc.server.main import register_handler
from emu_rpc.server.context import _to_int, _to_bytes
from Library.memory import memrange


def _resolve_script_address(value, args, argc: int) -> int:
    """Resolve a fixed address or an argument-relative address."""
    if isinstance(value, dict):
        if set(value) - {"arg", "offset"} or "arg" not in value:
            raise ValueError(
                "Script address objects require 'arg' and optional 'offset'"
            )
        arg_index = _to_int(value["arg"])
        offset = _to_int(value.get("offset", 0))
        if arg_index is None or not 0 <= arg_index < argc:
            raise ValueError(f"Script address argument index must be in [0, {argc})")
        return (args[arg_index] + offset) & 0xFFFFFFFF
    address = _to_int(value)
    if address is None:
        raise ValueError(
            "Script address must be an integer or argument-relative object"
        )
    return address


def _resolve_script_value(value, args, argc: int, label: str) -> int:
    if isinstance(value, dict):
        if set(value) != {"arg"}:
            raise ValueError(f"{label} argument references require only 'arg'")
        index = _to_int(value["arg"])
        if index is None or not 0 <= index < argc:
            raise ValueError(f"{label} argument index must be in [0, {argc})")
        return args[index]
    resolved = _to_int(value)
    if resolved is None:
        raise ValueError(f"{label} must be an integer or argument reference")
    return resolved


def _map_missing_pages(engine, address: int, length: int) -> None:
    """Map only the page gaps needed to cover a dynamic transfer destination."""
    if length <= 0:
        return
    page_size = 0x1000
    start = address & ~(page_size - 1)
    end = (address + length + page_size - 1) & ~(page_size - 1)
    cursor = start
    for region_start, region_end, _permissions in sorted(engine.mem_regions()):
        region_end += 1  # Unicorn reports inclusive end addresses.
        if region_end <= cursor:
            continue
        if region_start >= end:
            break
        if region_start > cursor:
            engine.mem_map(cursor, region_start - cursor)
        cursor = max(cursor, min(end, region_end))
        if cursor >= end:
            return
    if cursor < end:
        engine.mem_map(cursor, end - cursor)


def _normalize_hook_actions(actions, argc: int):
    if not isinstance(actions, list) or not actions:
        raise ValueError("'actions' must be a non-empty list")

    normalized = []
    for action_index, action in enumerate(actions):
        if not isinstance(action, dict) or set(action) - {
            "operations",
            "retval",
            "when",
            "skip_retval",
        }:
            raise ValueError(f"Action {action_index} contains an unsupported field")
        operations = action.get("operations", [])
        if not isinstance(operations, list):
            raise ValueError(f"Action {action_index} 'operations' must be a list")

        condition = None
        skip_retval = 0
        if "when" in action:
            when = action["when"]
            if not isinstance(when, dict):
                raise ValueError(
                    f"Action {action_index} 'when' requires 'arg' and exactly "
                    "one of 'equals', 'not_equals', or 'mapped'"
                )
            condition_keys = [
                key for key in ("equals", "not_equals", "mapped") if key in when
            ]
            if "arg" not in when or len(when) != 2 or len(condition_keys) != 1:
                raise ValueError(
                    f"Action {action_index} 'when' requires 'arg' and exactly "
                    "one of 'equals', 'not_equals', or 'mapped'"
                )
            arg_index = _to_int(when["arg"])
            if arg_index is None or not 0 <= arg_index < argc:
                raise ValueError(
                    f"Action {action_index} condition argument index "
                    f"must be in [0, {argc})"
                )
            comparison = condition_keys[0]
            if comparison == "mapped":
                compare_value = when["mapped"]
                if type(compare_value) is not bool:
                    raise ValueError(
                        f"Action {action_index} condition 'mapped' must be a boolean"
                    )
            else:
                compare_value = _to_int(when[comparison])
                if compare_value is None:
                    raise ValueError(
                        f"Action {action_index} condition value must be an integer"
                    )
            condition = (comparison, arg_index, compare_value)
            skip_retval = _to_int(action.get("skip_retval", 0))
            if skip_retval is None:
                raise ValueError(
                    f"Action {action_index} 'skip_retval' must be an integer"
                )
        elif "skip_retval" in action:
            raise ValueError(
                f"Action {action_index} 'skip_retval' requires a 'when' condition"
            )

        normalized_operations = []
        for operation_index, operation in enumerate(operations):
            if not isinstance(operation, dict) or len(operation) != 1:
                raise ValueError(
                    f"Action {action_index} operation {operation_index} must have one operation"
                )
            if "write" in operation:
                write = operation["write"]
                if not isinstance(write, dict) or set(write) != {"address", "data"}:
                    raise ValueError(
                        "A script write requires exactly 'address' and 'data'"
                    )
                data = _to_bytes(write["data"])
                if not isinstance(data, bytes):
                    raise ValueError(
                        "Script write data must be a hex string or byte list"
                    )
                # Validate the address shape and argument index at registration time.
                address = write["address"]
                if isinstance(address, dict):
                    if set(address) - {"arg", "offset"} or "arg" not in address:
                        raise ValueError(
                            "Script address objects require 'arg' and optional 'offset'"
                        )
                    arg_index = _to_int(address["arg"])
                    if arg_index is None or not 0 <= arg_index < argc:
                        raise ValueError(
                            f"Script address argument index must be in [0, {argc})"
                        )
                    offset = _to_int(address.get("offset", 0))
                    if offset is None:
                        raise ValueError("Script address offset must be an integer")
                    address = {"arg": arg_index, "offset": offset}
                else:
                    address = _to_int(address)
                    if address is None:
                        raise ValueError("Script address must be an integer")
                normalized_operations.append(("write", address, data))
            elif "copy" in operation:
                copy = operation["copy"]
                if not isinstance(copy, dict) or set(copy) != {
                    "destination",
                    "source",
                    "length",
                }:
                    raise ValueError(
                        "A script copy requires exactly 'destination', 'source', and 'length'"
                    )
                destination = copy["destination"]
                source = copy["source"]
                length = _to_int(copy["length"])
                if length is None or length < 0:
                    raise ValueError(
                        "Script copy length must be a non-negative integer"
                    )
                # Reuse the resolver's validation without needing live arguments.
                for address in (destination, source):
                    if isinstance(address, dict):
                        if set(address) - {"arg", "offset"} or "arg" not in address:
                            raise ValueError(
                                "Script address objects require 'arg' and optional 'offset'"
                            )
                        arg_index = _to_int(address["arg"])
                        offset = _to_int(address.get("offset", 0))
                        if (
                            arg_index is None
                            or not 0 <= arg_index < argc
                            or offset is None
                        ):
                            raise ValueError(
                                f"Script address argument index must be in [0, {argc})"
                            )
                    elif _to_int(address) is None:
                        raise ValueError("Script address must be an integer")
                normalized_operations.append(("copy", destination, source, length))
            elif "stream_copy" in operation:
                stream = operation["stream_copy"]
                required = {"destination", "source", "capacity_pointer", "total_length"}
                if (
                    not isinstance(stream, dict)
                    or not required.issubset(stream)
                    or set(stream) - required - {"interleave", "map_destination"}
                ):
                    raise ValueError(
                        "A script stream_copy requires exactly 'destination', "
                        "'source', 'capacity_pointer', and 'total_length', with "
                        "optional 'interleave' and 'map_destination'"
                    )
                destination = stream["destination"]
                source = stream["source"]
                capacity_pointer = stream["capacity_pointer"]
                total_length = _to_int(stream["total_length"])
                if total_length is None or not 0 < total_length <= 0x40000000:
                    raise ValueError(
                        "A script stream_copy total_length must be in [1, 0x40000000]"
                    )
                interleave = None
                if "interleave" in stream:
                    interleave = _to_bytes(stream["interleave"])
                    if not isinstance(interleave, bytes) or not interleave:
                        raise ValueError(
                            "A script stream_copy interleave must be non-empty bytes"
                        )
                    if len(interleave) > 0x10000:
                        raise ValueError(
                            "A script stream_copy interleave exceeds 0x10000 bytes"
                        )
                map_destination = stream.get("map_destination", False)
                if type(map_destination) is not bool:
                    raise ValueError(
                        "A script stream_copy 'map_destination' must be a boolean"
                    )
                resolved_addresses = []
                for label, address in (
                    ("destination", destination),
                    ("source", source),
                    ("capacity_pointer", capacity_pointer),
                ):
                    if isinstance(address, dict):
                        if set(address) - {"arg", "offset"} or "arg" not in address:
                            raise ValueError(
                                "Script address objects require 'arg' and optional 'offset'"
                            )
                        arg_index = _to_int(address["arg"])
                        offset = _to_int(address.get("offset", 0))
                        if (
                            arg_index is None
                            or not 0 <= arg_index < argc
                            or offset is None
                        ):
                            raise ValueError(
                                f"Script {label} argument index must be in [0, {argc})"
                            )
                        address = {"arg": arg_index, "offset": offset}
                    else:
                        address = _to_int(address)
                        if address is None:
                            raise ValueError(
                                f"Script {label} must be an integer or argument reference"
                            )
                    resolved_addresses.append(address)
                destination, source, capacity_pointer = resolved_addresses
                normalized_operations.append(
                    (
                        "stream_copy",
                        destination,
                        source,
                        capacity_pointer,
                        total_length,
                        interleave,
                        map_destination,
                    )
                )
            elif "assert" in operation:
                assertion = operation["assert"]
                if not isinstance(assertion, dict) or set(assertion) != {
                    "address",
                    "data",
                }:
                    raise ValueError(
                        "A script assertion requires exactly 'address' and 'data'"
                    )
                expected = _to_bytes(assertion["data"])
                if not isinstance(expected, bytes) or not expected:
                    raise ValueError("Script assertion data must be non-empty bytes")
                address = assertion["address"]
                if isinstance(address, dict):
                    if set(address) - {"arg", "offset"} or "arg" not in address:
                        raise ValueError(
                            "Script address objects require 'arg' and optional 'offset'"
                        )
                    arg_index = _to_int(address["arg"])
                    offset = _to_int(address.get("offset", 0))
                    if arg_index is None or not 0 <= arg_index < argc or offset is None:
                        raise ValueError(
                            f"Script address argument index must be in [0, {argc})"
                        )
                    address = {"arg": arg_index, "offset": offset}
                else:
                    address = _to_int(address)
                    if address is None:
                        raise ValueError("Script address must be an integer")
                normalized_operations.append(("assert", address, expected))
            elif "fill" in operation:
                fill = operation["fill"]
                required = {"destination", "value", "length"}
                if (
                    not isinstance(fill, dict)
                    or not required.issubset(fill)
                    or set(fill) - required - {"map_destination"}
                ):
                    raise ValueError(
                        "A script fill requires 'destination', 'value', and "
                        "'length', with optional 'map_destination'"
                    )
                map_destination = fill.get("map_destination", False)
                if type(map_destination) is not bool:
                    raise ValueError(
                        "A script fill 'map_destination' must be a boolean"
                    )
                destination = fill["destination"]
                if isinstance(destination, dict):
                    if set(destination) - {"arg", "offset"} or "arg" not in destination:
                        raise ValueError(
                            "Script address objects require 'arg' and optional 'offset'"
                        )
                    arg_index = _to_int(destination["arg"])
                    offset = _to_int(destination.get("offset", 0))
                    if arg_index is None or not 0 <= arg_index < argc or offset is None:
                        raise ValueError(
                            f"Script address argument index must be in [0, {argc})"
                        )
                    destination = {"arg": arg_index, "offset": offset}
                else:
                    destination = _to_int(destination)
                    if destination is None:
                        raise ValueError("Script address must be an integer")
                value = fill["value"]
                length = fill["length"]
                for label, item in (("fill value", value), ("fill length", length)):
                    if isinstance(item, dict):
                        if set(item) != {"arg"}:
                            raise ValueError(
                                f"{label} argument references require only 'arg'"
                            )
                        arg_index = _to_int(item["arg"])
                        if arg_index is None or not 0 <= arg_index < argc:
                            raise ValueError(
                                f"{label} argument index must be in [0, {argc})"
                            )
                    elif _to_int(item) is None:
                        raise ValueError(
                            f"{label} must be an integer or argument reference"
                        )
                normalized_operations.append(
                    ("fill", destination, value, length, map_destination)
                )
            else:
                raise ValueError(f"Unknown script operation in action {action_index}")

        if any(operation[0] == "stream_copy" for operation in normalized_operations):
            if len(normalized_operations) != 1:
                raise ValueError(
                    f"Action {action_index} stream_copy must be its only operation"
                )

        retval = action.get("retval", 0)
        if isinstance(retval, dict):
            if set(retval) != {"arg"}:
                raise ValueError("Script retval argument references require only 'arg'")
            arg_index = _to_int(retval["arg"])
            if arg_index is None or not 0 <= arg_index < argc:
                raise ValueError(f"Script retval argument index must be in [0, {argc})")
            retval = {"arg": arg_index}
        else:
            retval = _to_int(retval)
            if retval is None:
                raise ValueError(
                    f"Action {action_index} retval must be an integer or argument reference"
                )
        normalized.append((normalized_operations, retval, condition, skip_retval))
    return normalized


def _handle_hook_sequence(ctx, args: dict):
    address = _to_int(args.get("address"))
    argc = _to_int(args.get("argc", 4))
    if address is None:
        raise ValueError("'address' is required")
    if argc is None or not 1 <= argc <= 8:
        raise ValueError("'argc' must be between 1 and 8")
    repeat_last = args.get("repeat_last", False)
    if type(repeat_last) is not bool:
        raise ValueError("'repeat_last' must be a boolean")
    capture_args = args.get("capture_args", False)
    if type(capture_args) is not bool:
        raise ValueError("'capture_args' must be a boolean")
    name = args.get("name", "scripted_hook")
    actions = _normalize_hook_actions(args.get("actions"), argc)
    counter_address = (
        _to_int(args.get("counter_address")) if "counter_address" in args else None
    )
    state = {
        "calls": 0,
        "actions_applied": 0,
        "exhausted_calls": 0,
        "repeat_last": repeat_last,
        "errors": [],
    }
    if capture_args:
        state["argument_trace"] = []
        state["argument_trace_dropped"] = 0
    has_conditional_actions = any(action[2] is not None for action in actions)
    if has_conditional_actions:
        state["conditional_skips"] = 0
    has_stream_actions = any(
        operation[0] == "stream_copy"
        for operations, _retval, _condition, _skip_retval in actions
        for operation in operations
    )
    stream_cursors = {}
    if has_stream_actions:
        state["stream_progress"] = {}
    action_cursor = 0

    def scripted_hook(backend, _out, callback_args):
        nonlocal action_cursor
        call_index = state["calls"]
        state["calls"] += 1
        if capture_args:
            if len(state["argument_trace"]) < 256:
                trace_entry = {
                    "call": call_index + 1,
                    "args": [int(callback_args[index]) for index in range(argc)],
                }
                for label, register_name in (
                    ("pc", "REG_PC"),
                    ("sp", "REG_SP"),
                    ("lr", "REG_RA"),
                ):
                    register = getattr(backend, register_name, None)
                    if register is not None:
                        trace_entry[label] = int(backend.engine.reg_read(register))
                state["argument_trace"].append(trace_entry)
            else:
                state["argument_trace_dropped"] += 1
        if counter_address is not None:
            previous = int.from_bytes(
                backend.engine.mem_read(counter_address, 4), "little"
            )
            backend.engine.mem_write(
                counter_address, ((previous + 1) & 0xFFFFFFFF).to_bytes(4, "little")
            )

        if action_cursor >= len(actions):
            if repeat_last:
                action_index = len(actions) - 1
            else:
                state["exhausted_calls"] += 1
                return 0
        else:
            action_index = action_cursor

        operations, retval, condition, skip_retval = actions[action_index]
        action_complete = True
        if condition is not None:
            comparison, argument_index, expected = condition
            argument_value = int(callback_args[argument_index])
            if comparison == "mapped":
                is_mapped = any(
                    start <= argument_value <= end
                    for start, end, _permissions in backend.engine.mem_regions()
                )
                matches = is_mapped is expected
            else:
                matches = (
                    argument_value == expected
                    if comparison == "equals"
                    else argument_value != expected
                )
            if not matches:
                state["conditional_skips"] += 1
                return skip_retval

        operation_index = None
        operation_details = {}
        try:
            for operation_index, operation in enumerate(operations):
                if operation[0] == "write":
                    _, target, data = operation
                    target_address = _resolve_script_address(
                        target, callback_args, argc
                    )
                    operation_details = {
                        "type": "write",
                        "address": target_address,
                        "length": len(data),
                    }
                    backend.engine.mem_write(target_address, data)
                elif operation[0] == "copy":
                    _, destination, source, length = operation
                    destination_address = _resolve_script_address(
                        destination, callback_args, argc
                    )
                    source_address = _resolve_script_address(
                        source, callback_args, argc
                    )
                    operation_details = {
                        "type": "copy",
                        "destination": destination_address,
                        "source": source_address,
                        "length": length,
                    }
                    data = backend.engine.mem_read(source_address, length)
                    backend.engine.mem_write(destination_address, bytes(data))
                elif operation[0] == "stream_copy":
                    (
                        _,
                        destination,
                        source,
                        capacity_pointer,
                        total_length,
                        interleave,
                        map_destination,
                    ) = operation
                    destination_address = _resolve_script_address(
                        destination, callback_args, argc
                    )
                    source_address = _resolve_script_address(
                        source, callback_args, argc
                    )
                    capacity_address = _resolve_script_address(
                        capacity_pointer, callback_args, argc
                    )
                    stream_state = stream_cursors.setdefault(
                        action_index,
                        {
                            "offset": 0,
                            "interleave_next": interleave is not None,
                            "destination_mapped": False,
                        },
                    )
                    stream_offset = stream_state["offset"]
                    capacity = int.from_bytes(
                        backend.engine.mem_read(capacity_address, 4), "little"
                    )
                    if interleave is not None and stream_state["interleave_next"]:
                        if capacity < len(interleave):
                            raise ValueError(
                                f"Stream interleave needs {len(interleave)} bytes, "
                                f"but callback capacity is {capacity}"
                            )
                        operation_details = {
                            "type": "stream_copy_interleave",
                            "destination": destination_address,
                            "capacity_pointer": capacity_address,
                            "capacity": capacity,
                            "length": len(interleave),
                        }
                        if map_destination:
                            _map_missing_pages(
                                backend.engine, destination_address, len(interleave)
                            )
                        backend.engine.mem_write(destination_address, interleave)
                        backend.engine.mem_write(
                            capacity_address, len(interleave).to_bytes(4, "little")
                        )
                        stream_state["interleave_next"] = False
                        progress = {"copied": stream_offset, "total": total_length}
                        progress["phase"] = "data"
                        state["stream_progress"][str(action_index)] = progress
                        action_complete = False
                    else:
                        if capacity <= 0 and stream_offset < total_length:
                            raise ValueError(
                                f"Stream capacity is zero with "
                                f"{total_length - stream_offset} bytes remaining"
                            )
                        copied = min(capacity, total_length - stream_offset)
                        operation_details = {
                            "type": "stream_copy",
                            "destination": destination_address,
                            "source": source_address + stream_offset,
                            "capacity_pointer": capacity_address,
                            "capacity": capacity,
                            "total_length": total_length,
                            "offset": stream_offset,
                            "length": copied,
                        }
                        if copied:
                            data = backend.engine.mem_read(
                                source_address + stream_offset, copied
                            )
                            if (
                                map_destination
                                and not stream_state["destination_mapped"]
                            ):
                                _map_missing_pages(
                                    backend.engine,
                                    destination_address,
                                    total_length - stream_offset,
                                )
                                stream_state["destination_mapped"] = True
                            backend.engine.mem_write(destination_address, bytes(data))
                        backend.engine.mem_write(
                            capacity_address, copied.to_bytes(4, "little")
                        )
                        stream_offset += copied
                        stream_state["offset"] = stream_offset
                        progress = {"copied": stream_offset, "total": total_length}
                        if interleave is not None:
                            stream_state["interleave_next"] = (
                                stream_offset < total_length
                            )
                            progress["phase"] = (
                                "interleave"
                                if stream_offset < total_length
                                else "complete"
                            )
                        state["stream_progress"][str(action_index)] = progress
                        action_complete = stream_offset >= total_length
                elif operation[0] == "assert":
                    _, target, expected = operation
                    target_address = _resolve_script_address(
                        target, callback_args, argc
                    )
                    operation_details = {
                        "type": "assert",
                        "address": target_address,
                        "length": len(expected),
                    }
                    actual = bytes(
                        backend.engine.mem_read(target_address, len(expected))
                    )
                    if actual != expected:
                        raise ValueError(
                            f"Memory assertion failed at {target_address:#x}: "
                            f"expected {expected.hex()}, got {actual.hex()}"
                        )
                else:
                    _, destination, value, length, map_destination = operation
                    destination_address = _resolve_script_address(
                        destination, callback_args, argc
                    )
                    fill_value = _resolve_script_value(
                        value, callback_args, argc, "fill value"
                    )
                    fill_length = _resolve_script_value(
                        length, callback_args, argc, "fill length"
                    )
                    operation_details = {
                        "type": "fill",
                        "destination": destination_address,
                        "value": fill_value,
                        "length": fill_length,
                    }
                    if not 0 <= fill_value <= 0xFF:
                        raise ValueError(
                            f"Fill byte must be in [0, 255], got {fill_value}"
                        )
                    if not 0 <= fill_length <= 0x10000000:
                        raise ValueError(
                            f"Fill length is outside the supported range: {fill_length}"
                        )
                    if map_destination:
                        _map_missing_pages(
                            backend.engine, destination_address, fill_length
                        )
                    chunk = bytes([fill_value]) * min(fill_length, 0x100000)
                    for offset in range(0, fill_length, len(chunk) or 1):
                        backend.engine.mem_write(
                            destination_address + offset,
                            chunk[: min(len(chunk), fill_length - offset)],
                        )
        except Exception as error:
            state["errors"].append(
                {
                    "call": call_index,
                    "args": [int(callback_args[index]) for index in range(argc)],
                    "operation_index": operation_index,
                    "operation": operation_details,
                    "message": str(error),
                }
            )
            return 0xFFFFFFFF
        state["actions_applied"] += 1
        if (
            action_cursor < len(actions)
            and action_index == action_cursor
            and action_complete
        ):
            action_cursor += 1
        return _resolve_script_value(retval, callback_args, argc, "retval")

    ctx.emu.hook(address=address, func=scripted_hook, argc=argc, balance=False)
    if not hasattr(ctx, "_rpc_hook_sequences"):
        ctx._rpc_hook_sequences = {}
    ctx._rpc_hook_sequences[address] = state
    return {"address": address, "name": name, "actions": len(actions), "argc": argc}


def _handle_hook_sequence_status(ctx, args: dict):
    address = _to_int(args.get("address"))
    state = getattr(ctx, "_rpc_hook_sequences", {}).get(address)
    if state is None:
        raise ValueError(f"No scripted hook registered at {address:#x}")
    return {"address": address, **state}


def _handle_record_calls(ctx, args: dict):
    """Record register arguments at a function entry without changing execution."""
    address = _to_int(args.get("address"))
    argc = _to_int(args.get("argc", 4))
    max_events = _to_int(args.get("max_events", 256))
    if address is None:
        raise ValueError("'address' is required")
    if ctx.emu is None or ctx.emu.emu is None:
        raise RuntimeError("No emulator instance. Call 'create' first.")
    backend = ctx.emu.emu
    arg_registers = getattr(backend, "REG_ARGS", [])
    if argc is None or not 1 <= argc <= len(arg_registers):
        raise ValueError(
            f"'argc' must be between 1 and {len(arg_registers)} for this architecture"
        )
    if max_events is None or not 1 <= max_events <= 10000:
        raise ValueError("'max_events' must be between 1 and 10000")

    capture = args.get("capture")
    if capture is not None:
        if not isinstance(capture, dict) or set(capture) - {
            "address_arg",
            "length_arg",
            "length",
            "max_length",
        }:
            raise ValueError(
                "'capture' must describe address_arg and length_arg or length"
            )
        address_arg = _to_int(capture.get("address_arg"))
        length_arg = (
            _to_int(capture.get("length_arg")) if "length_arg" in capture else None
        )
        fixed_length = _to_int(capture.get("length")) if "length" in capture else None
        max_length = _to_int(capture.get("max_length", 256))
        if address_arg is None or not 0 <= address_arg < argc:
            raise ValueError(f"capture address_arg must be in [0, {argc})")
        if (length_arg is None) == (fixed_length is None):
            raise ValueError("capture requires exactly one of length_arg or length")
        if length_arg is not None and not 0 <= length_arg < argc:
            raise ValueError(f"capture length_arg must be in [0, {argc})")
        if fixed_length is not None and fixed_length < 0:
            raise ValueError("capture length must be non-negative")
        if max_length is None or not 0 <= max_length <= 0x10000:
            raise ValueError("capture max_length must be in [0, 0x10000]")
        capture = {
            "address_arg": address_arg,
            "length_arg": length_arg,
            "length": fixed_length,
            "max_length": max_length,
        }

    name = args.get("name", f"call_{address:#x}")
    state = {
        "address": address,
        "name": name,
        "argc": argc,
        "max_events": max_events,
        "calls": 0,
        "dropped": 0,
        "events": [],
    }

    def record_entry(engine, _emu_backend):
        state["calls"] += 1
        if len(state["events"]) >= max_events:
            state["dropped"] += 1
            return
        event = {
            "call": state["calls"],
            "pc": int(engine.reg_read(backend.REG_PC)),
            "sp": int(engine.reg_read(backend.REG_SP)),
            "args": [int(engine.reg_read(reg)) for reg in arg_registers[:argc]],
        }
        if capture is not None:
            captured_address = event["args"][capture["address_arg"]]
            requested_length = (
                event["args"][capture["length_arg"]]
                if capture["length_arg"] is not None
                else capture["length"]
            )
            capture_length = min(requested_length, capture["max_length"])
            captured = {
                "address": captured_address,
                "requested_length": requested_length,
                "data": "",
            }
            try:
                captured["data"] = bytes(
                    engine.mem_read(captured_address, capture_length)
                ).hex()
            except Exception as error:
                captured["error"] = str(error)
            event["capture"] = captured
        state["events"].append(event)

    if not backend.break_n_run_code(address, record_entry):
        raise ValueError(
            f"A breakpoint or recorder is already installed at {address:#x}"
        )
    if not hasattr(ctx, "_rpc_call_recorders"):
        ctx._rpc_call_recorders = {}
    ctx._rpc_call_recorders[address] = state
    return {key: state[key] for key in ("address", "name", "argc", "max_events")}


def _handle_record_calls_status(ctx, args: dict):
    address = _to_int(args.get("address"))
    if address is None:
        raise ValueError("'address' is required")
    state = getattr(ctx, "_rpc_call_recorders", {}).get(address)
    if state is None:
        raise ValueError(f"No call recorder registered at {address:#x}")
    return {**state, "events": list(state["events"])}


def _handle_skip_func(ctx, args: dict):
    address = _to_int(args.get("address"))
    name = args.get("name", "")
    retval = _to_int(args.get("retval", 0))
    ctx.emu.skip_func(address=address, name=name, retval=retval)
    return {"address": address, "retval": retval}


def _handle_break_n_jump(ctx, args: dict):
    from_address = _to_int(args.get("from_address"))
    to_address = _to_int(args.get("to_address"))
    ctx.emu.break_n_jump(from_address=from_address, to_address=to_address)
    return {"from": from_address, "to": to_address}


def _handle_break_n_read(ctx, args: dict):
    address = _to_int(args.get("address"))
    register = ctx.resolve_reg(args.get("register"))
    length = _to_int(args.get("length")) if "length" in args else None
    register_length = (
        _to_int(args.get("register_length")) if "register_length" in args else None
    )
    name = args.get("name", "")
    ctx.emu.break_n_read(
        address=address,
        register=register,
        length=length,
        register_length=register_length,
        name=name,
    )
    return {"address": address, "register": args.get("register")}


def _handle_break_n_write(ctx, args: dict):
    address = _to_int(args.get("address"))
    register = ctx.resolve_reg(args.get("register")) if "register" in args else None
    offset = _to_int(args.get("offset")) if "offset" in args else None
    data = _to_bytes(args.get("data")) if "data" in args else None
    name = args.get("name", "")
    ctx.emu.break_n_write(
        address=address,
        register=register,
        offset=offset,
        data=data,
        name=name,
    )
    return {"address": address}


def _handle_skip(ctx, args: dict):
    address = _to_int(args.get("address"))
    ctx.emu.skip(address=address)
    return {"address": address}


def _handle_set_mem_hook(ctx, args: dict):
    start = _to_int(args.get("start"))
    end = _to_int(args.get("end")) if "end" in args else None
    access = args.get("access")
    value = _to_int(args.get("value")) if "value" in args else None
    mr = memrange(start=start, end=end, access=access, value=value)
    ctx.emu.set_mem_hook(mr)
    return {"start": start, "end": end}


register_handler("skip_func", _handle_skip_func)
register_handler("hook_sequence", _handle_hook_sequence)
register_handler("hook_sequence_status", _handle_hook_sequence_status)
register_handler("record_calls", _handle_record_calls)
register_handler("record_calls_status", _handle_record_calls_status)
register_handler("break_n_jump", _handle_break_n_jump)
register_handler("break_n_read", _handle_break_n_read)
register_handler("break_n_write", _handle_break_n_write)
register_handler("skip", _handle_skip)
register_handler("set_mem_hook", _handle_set_mem_hook)
