# vrtd Coding Style

This document describes the coding conventions used throughout vrtd.
They are descriptive — documenting patterns already established in the
codebase — not aspirational. Contributors should follow them for
consistency, clarity, and correctness.

## Language and toolchain

vrtd is **not** written in portable POSIX C. It intentionally uses C11,
GNU compiler extensions (supported by both GCC and Clang), glibc
features, libsystemd, and Linux-specific syscalls. The goal is a modern
systemd daemon that leverages all the tools at our disposal.

The language standard is **C11** with GNU extensions (`-std=gnu11`).
C23 features should not be used unless they are available as GNU
extensions under `-std=gnu11`.

The minimum required versions are those shipped by Ubuntu 22.04 LTS:

| Dependency | Minimum version |
|------------|-----------------|
| CMake | 3.22.1 |
| GCC | 11.4.0 |
| glibc | 2.35 |
| Linux | 5.15.0 |
| libsystemd | 249.11 |

All `.c` source files must start with `#define _GNU_SOURCE` after the
copyright header and before including any other headers.

## Error handling

There is no generally idiomatic way to do error handling in C. Each
project uses its own convention. The following is the convention for
vrtd.

### Return value convention

Functions that can fail return an `int`: `-1` for failure, `0` for
success.

- If a function would naturally be `void` but can fail, make it return
  `int` instead.
- If a function would naturally return a non-`int` type but can fail,
  return `int` and pass the result via a pointer parameter.
- Do not use integers of smaller sizes for the return value. The value
  is returned as a constant, checked immediately, and never used again
  — it will only ever live in a register.
- Do **not** return other negative values as failures. The error
  handling macros check `== -1` specifically.

When a function needs to return a value but can also fail, prefer
the pointer-out pattern:

```c
/* Before: cannot signal failure */
double div(double x, double y)
{
    return x / y;
}

/* After: returns -1 on failure, result via pointer */
int div_safe(double x, double y, double *result)
{
    if (y == 0.0) {
        return -1;
    }

    if (result == NULL) {
        /* Caller does not need the result — not an error. */
        return 0;
    }

    *result = x / y;

    return 0;
}
```

Use this pattern also when `-1` is a valid value for an `int` result.

### The PROPAGATE_ERROR macro family

`utils.h` provides a set of macros that make error handling more
ergonomic. Each macro evaluates an expression, checks the result
against a type-specific failure condition, and — if the check fails —
optionally logs a message via `sd_journal_print` and returns `-1` from
the calling function.

| Macro | Failure condition | Logging |
|-------|-------------------|---------|
| `PROPAGATE_ERROR(expr)` | `== -1` | None |
| `PROPAGATE_ERROR_NULL(expr)` | `== NULL` | None |
| `PROPAGATE_ERROR_SD(expr)` | `< 0` | None |
| `PROPAGATE_ERROR_LOG(expr, LVL, FMT, ...)` | `== -1` | `sd_journal_print` |
| `PROPAGATE_ERROR_NULL_LOG(expr, LVL, FMT, ...)` | `== NULL` | `sd_journal_print` |
| `PROPAGATE_ERROR_STDC_LOG(expr, LVL, FMT, ...)` | `== -1` | Appends `: %m` (strerror) |
| `PROPAGATE_ERROR_NULL_STDC_LOG(expr, LVL, FMT, ...)` | `== NULL` | Appends `: %m` (strerror) |
| `PROPAGATE_ERROR_SD_LOG(expr, LVL, FMT, ...)` | `< 0` | Appends systemd error string |

The three conventions handled are:
- **POSIX** (`== -1`): used by most vrtd internal functions.
- **NULL** (`== NULL`): used for allocation and pointer-returning functions.
- **systemd** (`< 0`): used for `sd_*` library calls that return negative errno.

Example:

```c
int foo(void)
{
    int ret = bar();
    PROPAGATE_ERROR(ret);

    /* bar() succeeded — continue. */

    ret = open_resource();
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Failed to open resource");

    return 0;
}
```

If `bar()` returns `-1`, `foo()` immediately returns `-1`. If
`open_resource()` returns `-1`, `foo()` logs the error (with `errno`
context) and returns `-1`.

The `PROPAGATE_ERROR` macros only fit a value that already follows one of
the three conventions. `PROPAGATE_ERROR` tests `== -1`, so do not wrap a
call that can return other non-zero failure values: `pthread_*` functions
return a positive error number, AMI returns `AMI_STATUS_*`, and
`getpwnam_r` returns its error instead of setting `errno`. Spell such
conditions out with the `FAIL_*_IF` macros below.

### The FAIL_IF macro family

Where `PROPAGATE_ERROR_*` inspect the value of an expression, the
`FAIL_*_IF` macros test a condition and return `-1` when it holds. Use
them instead of an `if` block that only logs, sets `errno`, and returns
`-1`.

| Macro | Action when `COND` holds |
|-------|--------------------------|
| `FAIL_IF(COND)` | `return -1` |
| `FAIL_IF_LOG(COND, LVL, FMT, ...)` | log, `return -1` |
| `FAIL_ERRNO_IF(COND, ERR)` | `errno = ERR`, `return -1` |
| `FAIL_ERRNO_IF_LOG(COND, ERR, LVL, FMT, ...)` | `errno = ERR`, log, `return -1` |

The `_ERRNO` variants set `errno` before logging, so the message may print
it with `%m`:

```c
int pci_bdf_parse(const char *bdf, struct pci_addr *out)
{
    FAIL_ERRNO_IF(bdf == NULL || out == NULL, EINVAL);

    size_t len = strnlen(bdf, VRTD_PCI_BDF_LEN);
    FAIL_ERRNO_IF_LOG(len >= VRTD_PCI_BDF_LEN, ENAMETOOLONG, LOG_ERR,
                      "BDF too long: %m");

    /* ... */
}
```

Never write `PROPAGATE_ERROR_LOG(-1, ...)` to log and fail; that is what
`FAIL_IF_LOG` is for.

All of these macros contain `return -1`, so they may only be used in
functions that follow the `-1`/`0` convention. Request handlers have their
own family that returns a wire status; see [Request handlers](#request-handlers).

### goto-based cleanup

When a function acquires multiple resources and `PROPAGATE_ERROR` alone
cannot release them, use a `goto fail` pattern with a cleanup label:

```c
int multi_resource_init(struct thing *t)
{
    /* Zero-initialise so cleanup is safe on early failure. */
    *t = (struct thing) {
        .fd = -1,
        .buf = NULL,
        .resource_acquired = false,
    };

    int ret = acquire_first(t);
    if (ret == -1) {
        goto fail;
    }

    t->resource_acquired = true;

    ret = acquire_second(t);
    if (ret == -1) {
        goto fail;
    }

    return 0;

fail:
    cleanup_thing(t);
    return -1;
}
```

The cleanup function inspects flags and sentinel values (like `fd == -1`
or `resource_acquired == false`) to safely skip resources that were
never acquired.

## Resource management (RAII in C)

### The `_cleanup_` macro

vrtd uses `__attribute__((cleanup))` for automatic resource cleanup
when variables go out of scope — RAII-style resource management in C:

```c
#define _cleanup_(FOO) __attribute__((cleanup(FOO)))
```

When a variable annotated with `_cleanup_(fn)` goes out of scope, the
compiler calls `fn` with a pointer to that variable.

### Standard cleanup functions

| Function | Type | Action |
|----------|------|--------|
| `cleanup_free` | `void *` | `free()` + NULL |
| `cleanup_fd` | `int` | `close()` if `>= 0`, then -1 |
| `cleanup_argv` | `char **` | Frees each string, then the array, + NULL |

Hand ownership off by setting the variable to `NULL` (or `-1` for a
descriptor) once it has been transferred:

```c
_cleanup_(cleanup_fd)
int fd = client_take_in_fd(client);   /* closed on every error return */

ret = design_writer_submit_fd_async(writer, fd);
PROPAGATE_ERROR(ret);

fd = -1;                              /* the writer owns it now */
```

Module-specific cleanup functions follow the naming convention:
- `cleanup_<type>(T *)` — primary cleanup (e.g. `cleanup_buffer`,
  `cleanup_role`)
- `cleanup_<type>p(T **)` — indirect variant for use with `_cleanup_`;
  calls `cleanup_<type>(*p)` and NULLs `*p`

### Usage

```c
_cleanup_(cleanup_free)
char *name = NULL;

int ret = asprintf(&name, "device-%u", id);
PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Allocation failed");

/* name is automatically freed when this scope exits,
   whether by return, goto, or reaching the closing brace. */
```

## Ownership conventions

### Struct member annotations

Annotate struct members with comments to document who is responsible
for freeing a resource:

```c
struct buffer {
    struct slash_qdma *qdma;           /* non-owning */
    struct device_memory_map *map;     /* non-owning */
    uint64_t client_id;                /* owning connection id */
    int fd;                            /* owning (must be closed) */
};
```

- `/* non-owning */` — borrowed reference; the struct must not free it.
- `/* owning */` — the struct is responsible for releasing it.

### Partial initialization tracking

When a constructor acquires multiple resources, use boolean flags to
track which resources were successfully created:

```c
struct buffer {
    /* ... */
    bool allocation_valid;   /* address-space allocation exists */
    bool qpair_created;      /* QDMA queue pair exists */
};
```

Zero-initialize the struct (via designated initializers) before
beginning the multi-step setup. The cleanup function checks the flags
to skip resources that were never acquired:

```c
*buf = (struct buffer) {
    .fd = -1,
    .allocation_valid = false,
    .qpair_created = false,
};
```

### Ownership transfer

The `push_move` function (generated by `DECLARE_OWNING_PTR_ARRAY`)
transfers ownership of a pointer into the array by NULLing the source.
This prevents double-free:

```c
struct widget *w = widget_new();
widget_array_push_move(&widgets, &w);
/* w is now NULL — only the array owns the widget. */
```

## Type-safe generic data structures

`array.h` provides macro-generated dynamic arrays in two flavors.

### `DECLARE_ARRAY(name, T)`

Declares a value-type dynamic array. Elements are copied on push and
not individually freed on array destruction.

```c
DECLARE_ARRAY(int_array, int)

struct int_array arr = int_array_init();
int_array_push(&arr, 42);
printf("len=%zu, first=%d\n", arr.len, arr.d[0]);
int_array_free(&arr);
```

### `DECLARE_OWNING_PTR_ARRAY(name, T, cleanup)`

Declares a pointer-type dynamic array that owns its elements. On
destruction (or element removal), each element is passed through the
cleanup function.

```c
DECLARE_OWNING_PTR_ARRAY(widget_array, struct widget *, cleanup_widget)

struct widget_array widgets = widget_array_init();
struct widget *w = widget_new();
widget_array_push_move(&widgets, &w);   /* w is now NULL */
widget_array_free(&widgets);            /* calls cleanup_widget on each */
```

### Generated API

Both macros generate: `_init`, `_push`, `_pop`, `_pop_safe`, `_resize`,
`_shrink_to_fit`, `_zero`, `_free`.

`DECLARE_OWNING_PTR_ARRAY` additionally generates: `_push_move`,
`_rm_by_reference`.

### Pre-declared array types

| Type | Element | Flavor |
|------|---------|--------|
| `int_array` | `int` | value |
| `uint_array` | `unsigned int` | value |
| `gid_t_array` | `gid_t` | value |
| `str_array` | `char *` | owning (freed with `free`) |

## GNU extensions

The following GCC/Clang extensions are used throughout vrtd:

| Extension | vrtd usage | Purpose |
|-----------|-----------|---------|
| `__attribute__((cleanup))` | `_cleanup_(fn)` | RAII-style automatic cleanup |
| `__attribute__((warn_unused_result))` | `NODISCARD` | Force callers to check return values |
| `__auto_type` | `PROPAGATE_ERROR_*`, `max`, `min` | Type inference without double-evaluation |
| Statement expressions `({ })` | `max(a,b)`, `min(a,b)`, `PROPAGATE_ERROR_*` | Multi-statement macros that yield a value |
| `__builtin_expect` | `likely(x)`, `unlikely(x)` | Branch prediction hints |
| `__builtin_clz`, `__builtin_clzll` | `bit_ceil_u32`, `bit_ceil_u64` | Count leading zeros for power-of-two rounding |
| `_Generic` | `bit_ceil(n)` | Type-generic dispatch (C11, used with GCC builtins) |
| `##__VA_ARGS__` | `PROPAGATE_ERROR_*_LOG` | Suppress trailing comma with zero variadic args |
| `_GNU_SOURCE` glibc | `reallocarray`, `asprintf`, `strerrordesc_np`, `%m` | Extended libc functions |

## Naming conventions

| Element | Convention | Examples |
|---------|-----------|----------|
| Functions, variables | `snake_case` | `buffer_create`, `client_id` |
| Module prefixes | `<module>_` | `buffer_`, `allocator_`, `auth_`, `config_`, `request_`, `cleanup_` |
| Cleanup functions | `cleanup_<type>` / `cleanup_<type>p` | `cleanup_buffer`, `cleanup_bufferp` |
| Macros, constants | `UPPER_CASE` | `PROPAGATE_ERROR`, `LOG`, `HBM_REGIONS` |
| Struct types | `struct snake_case` (no typedefs) | `struct buffer`, `struct client` |
| Enum values | `UPPER_CASE` with type prefix | `ALLOCATION_TYPE_DDR`, `ALLOCATION_RESULT_SUCCESS` |
| Header guards | `VRTD_<NAME>_H` | `VRTD_UTILS_H`, `VRTD_BUFFER_H` |

## Formatting

- **Indentation**: 4 spaces. No tabs.
- **Control flow braces**: opening brace on the same line.
  ```c
  if (ret == -1) {
      return -1;
  }
  ```
- **Function definition braces**: opening brace on its own line.
  ```c
  int buffer_create(struct buffer *buf)
  {
      /* ... */
  }
  ```
  Short `static inline` helpers in headers may use same-line braces.
- **Designated initializers**: always used for struct initialization.
  ```c
  *buf = (struct buffer) {
      .fd = -1,
      .allocation_valid = false,
  };
  ```

## File structure

### Source files (`.c`)

1. MIT license header (block comment)
2. Doxygen `@file` / `@brief` comment
3. `#define _GNU_SOURCE`
4. Local (project) headers with quotes: `"buffer.h"`, `"utils.h"`
5. System headers with angle brackets: `<stdlib.h>`, `<errno.h>`
6. systemd headers: `<systemd/sd-journal.h>`, `<systemd/sd-event.h>`
7. File-scope constants and static prototypes
8. Function implementations

### Header files (`.h`)

1. MIT license header
2. Doxygen `@file` / `@brief` / `@section` documentation
3. Include guard (`#ifndef VRTD_<NAME>_H`)
4. Includes (same ordering as `.c`)
5. Constants and macro definitions
6. Type definitions (structs, enums)
7. Function declarations with Doxygen `@brief` / `@param` / `@return`
8. Static inline implementations (cleanup helpers, utilities)
9. `#endif`

## Logging

All daemon logging goes through the `LOG` macro, which is shorthand for
`sd_journal_print` (cast to `void` to suppress unused-result warnings):

```c
LOG(LOG_ERR, "Failed to open device %s", path);
LOG(LOG_DEBUG, "Buffer allocated: addr=0x%llx size=%llu", addr, size);
```

Log levels follow the syslog convention: `LOG_CRIT`, `LOG_ERR`,
`LOG_WARNING`, `LOG_INFO`, `LOG_DEBUG`.

`LOG` preserves `errno`, so a failure path can log before returning
without losing the error code its caller inspects.

Prefer the `_LOG` variants of the `PROPAGATE_ERROR` and `FAIL_IF` macros
over a manual `LOG` + `return -1` pair — they are more concise and harder
to get wrong.

## Request handlers

Every wire opcode is described by one entry of the request table in
`request.c`. The entry states its minimum body size, how it is authorized,
and whether its body names a target device:

```c
/*             opcode                      handler        authorization                      */
DEVICE_HANDLER(VRTD_REQ_GET_BAR_FD,        get_bar_fd,    AUTH_DEVICE(PERMISSION_BAR_ACCESS)),
HANDLER(VRTD_REQ_GET_NUM_DEVICES,          get_num_devices, AUTH_QUERY),
```

`request_dispatch()` enforces the entry before the handler runs: a short
body is answered with `VRTD_RET_BAD_REQUEST`, an unauthorized client with
`VRTD_RET_AUTH_ERROR`, and for a `DEVICE_HANDLER` an unknown `dev_number`
with `VRTD_RET_NOEXIST`. Do not repeat those checks in the handler. The
table is the place to review which permission each request needs.

Define the handler with `REQUEST_HANDLER(name)`. It receives the typed
request body `body` (`struct vrtd_req_<name>`), the response body `resp`
(`struct vrtd_resp_<name>`, pre-zeroed), `resp_size` (preset to the size of
the response struct), and `req`, which carries the client and, for device
requests, the resolved `req->device` and `req->dev_number`:

```c
REQUEST_HANDLER(get_bar_fd)
{
    const struct device *d = req->device;

    FAIL_REQUEST_IF(body->bar_number >= SIZEOF_ARRAY(d->bar_files), VRTD_RET_BAD_REQUEST,
                    LOG_WARNING, "get_bar_fd: invalid BAR number %u", (unsigned int)body->bar_number);

    /* ... */
    resp->len = bar_file->len;
    return VRTD_RET_OK;
}
```

Handlers return a `VRTD_RET_*` status, so they use the status counterparts
of the error macros:

| Macro | Action |
|-------|--------|
| `FAIL_REQUEST_IF(COND, STATUS, LVL, FMT, ...)` | log and `return STATUS` if `COND` holds |
| `PROPAGATE_STATUS(EXPR)` | `return` the status `EXPR` evaluates to unless it is `VRTD_RET_OK` |

On any status other than `VRTD_RET_OK` the reply carries no body and no
descriptors, so a handler may fail at any point after queueing a response.

Descriptors travel via `SCM_RIGHTS`:

- `client_take_in_fd()` takes ownership of the descriptor sent with the
  request (or returns -1). An untaken one is closed when the request ends.
- `client_queue_out_fd(client, fd, owned)` queues a descriptor for the
  reply. Pass `owned = true` for a descriptor opened only for this reply;
  it is closed once sent. Pass `false` for one that belongs to a device or
  buffer and stays open.
