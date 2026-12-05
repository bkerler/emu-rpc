# Refactor And Validation Plan

## Goals

- Make internal naming consistent without breaking the supported public API.
- Add uniform docopt-style docstrings to the maintained Python modules.
- Keep all shipped examples aligned with the live API.
- Improve reliability first, then optimize only where profiling shows value.
- Back the core behavior with `unittest` coverage under `tests/`.

## Phase 1: Freeze The Public API

Public surface for compatibility:

- `Emu`
- `IdaEmu`
- `BinjaEmu`
- `TraceOptions`
- `memrange`
- `alignAddr`
- Public backend methods currently exposed through `Emu`

Rules:

- Do not rename public callables in the compatibility layer without an alias and deprecation note.
- Treat underscore-prefixed methods as internal.
- Treat example-local helpers as nonpublic unless they are clearly intended to be imported elsewhere.

## Phase 2: Rename Nonpublic Functions

Rename targets:

- Module-local helpers in examples that are not part of the documented API.
- Internal helper classes and functions that currently look public but are implementation details.
- Old camelCase or mixed-case internal names when the change does not affect the public API.

Rename rules:

- Prefix internal helpers with `_`.
- Use `snake_case` for internal Python functions and methods.
- Keep backward-compatible aliases only where external user code is likely to rely on the old name.
- Rename in small batches with tests after each batch.

Initial candidates:

- Example-only helper functions such as `FDL_UsbGetChar`, `FDL_UsbWrite`, and other script-local shims.
- Internal helper containers like the hook argument adapter if they are later moved out of nested scopes.
- Legacy scratch helpers in `unittest/` that should either move into `tests/` or be deleted.

Concrete batches:

1. Example-local helpers in the DA scripts.
   These are the lowest-risk rename targets because they are only used within one script.
   Current candidates include callback-style helpers such as `memcpy`, `malloc`, `aes_round`, `gen_cmd`, `gen_head_chunk`, `gen_data_packets`, and `gen_tail_chunk`.

2. Internal nested helper classes in `Library/architecture.py`.
   `jump`, `read`, `write`, `runcode`, and the hook-local `Args` adapter are implementation details and should eventually move to underscore-prefixed names with stable typing.

3. Compatibility-layer method aliases.
   Public camelCase names such as `setData`, `setReg`, `getReg`, `showRegs`, `showData`, and `setTraceFilename` should remain callable, but a future cleanup pass can add snake_case aliases first and then gradually steer examples and docs toward them.

4. Legacy example module references.
   Any lingering references to the old `idaemu` module name or hardcoded checkout paths should be removed before renaming more internals.

## Phase 3: Docopt-Style Docstrings

Target files:

- `emulator.py`
- `Library/*.py`
- `Library/cpu/*.py`
- Maintained examples after they are stable

Docstring template:

```python
def function_name(...):
    """Short summary.

    Usage:
        function_name(...)

    Args:
        ...

    Returns:
        ...

    Raises:
        ...
    """
```

Rollout order:

1. Public API in `emulator.py`
2. Backend and memory helpers in `Library/`
3. CPU-specific helpers
4. Example-local hook callbacks and utility functions

Rules:

- Keep summaries short and behavior-focused.
- Prefer concrete argument semantics over type repetition.
- Document side effects for memory mapping, register mutation, tracing, and file I/O.

## Phase 4: Example Audit

Checks for every example:

- Constructor usage matches the current `Emu` API.
- Hook callbacks use supported argument access patterns.
- Trace constants use `TraceOptions`.
- Stale keywords such as `from_address` are removed.
- Scripts that require external files fail clearly when fixtures are missing.
- Scripts that are importable should be guarded with `if __name__ == "__main__":` where practical.

Validation:

- Keep AST-based static checks in `tests/test_example_api_usage.py`.
- Add targeted runtime smoke tests only for examples that do not depend on large external binaries or interactive tools.

## Phase 5: Reliability And Safety Improvements

Priorities:

- Remove mutable default arguments.
- Replace misuse of `assert` with explicit exceptions.
- Narrow broad exception handlers.
- Improve optional dependency handling.
- Keep compatibility shims only where they reduce example churn or user breakage.

## Phase 6: Optimization Plan

Approach:

- Profile before changing hot paths.
- Prefer simpler, safer wins before adding new dependencies.

Safe first optimizations:

- Reduce repeated allocations in memory initialization paths.
- Avoid repeated file scans or unnecessary `BytesIO` seeks.
- Cache lightweight derived values when reused in tight loops.
- Stream large chunk generation with generators where consumers already process items sequentially.

Concrete candidates from the current tree:

- `split_to_chunks()` currently reads the whole file and then materializes a full list of chunks. This is a strong generator 
  candidate because the packet builder already consumes chunks sequentially.

- `examples/5g_da2.py` and `examples/mt6789_da2.py`
  The USB and packet processing helpers repeatedly build temporary buffers and chunk lists. These should be profiled first and then converted to iterator-style producers where that reduces peak memory use.

- `Library/memory.py`
  Mapping and stack initialization paths are simple now, but repeated range rescans can be reduced if profiling shows them on the hot path during large firmware runs.

- `Library/elf.py`
  Temporary slicing during section-name parsing can be tightened if ELF startup becomes measurable in real workloads.

Generator candidates:

- Packet/chunk builders in the larger example scripts.
- Large file-splitting helpers that currently materialize full chunk lists.

Numba guidance:

- Only consider `numba` for pure-Python numeric loops after profiling shows a meaningful hotspot.
- Do not use it for Unicorn-driven execution paths, I/O-heavy code, or code that depends on complex Python objects.
- Keep `numba` optional, not required for the default test path.

## Phase 7: Test Expansion

Required coverage:

- Architecture construction and option handling
- Hook compatibility and skip behavior
- Memory alignment and merged mappings
- AArch64 pointer authentication
- Static example API checks

Next additions:

- Focused runtime tests for `eBlock()` and `eUntilAddress()`
- Raw-file and ELF-loading behavior
- x86 register dump correctness
- Additional MIPS smoke tests once Unicorn-backed execution fixtures are available
