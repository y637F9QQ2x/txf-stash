# txf-stash

Writes or reads a file through a KTM transaction so that non-transacted readers do not see the contents until commit. Three modes: atomic write (stash), in-transaction staging with rollback (ghost), and isolated read (retrieve). Built on TxF (Transactional NTFS).

## Mechanism

KTM (Kernel Transaction Manager) transactions require no special privileges: standard users can call `NtCreateTransaction` freely. Data written via a transacted file handle is isolated from non-transacted readers until commit: a process that opens the file through an ordinary (non-transacted) handle does not see the uncommitted contents. This is TxF transaction isolation at the filesystem level, not evasion of file-system minifilters. A minifilter layered above NTFS still receives the normal `IRP_MJ_CREATE`, `IRP_MJ_WRITE`, and `IRP_MJ_READ` callbacks for a transacted handle regardless of whether it is enlisted in the transaction; enlistment governs only the transaction-notification callbacks and `FltGetTransactionContext`, not visibility of the base I/O. `NtRollbackTransaction` discards the transacted file atomically. `NtCommitTransaction` materializes all transacted writes in a single atomic operation.

Three operational modes:

**Stash (mode 0)**: Atomic file write via TxF commit. Data is written within a transaction, so non-transacted readers do not observe the file contents until commit. After `NtCommitTransaction`, the file materializes on disk in a single atomic operation. A minifilter above NTFS still sees the write I/O as it is dispatched.

**Ghost (mode 1)**: In-transaction staging buffer. Data is written to a transacted "ghost file" that is never committed. The data is read back through the same transacted handle (output via `BeaconOutput`), then the transaction is rolled back. The file never commits, so it never appears in the directory or the MFT as a committed entry. This is not a zero-artifact operation: TxF records transaction activity in the resource-manager journal under `$Extend\$RmMetadata\$Txf` and in the volume `$LogFile`, and a minifilter can observe the write and read I/O while the transaction is live.

**Retrieve (mode 2)**: Isolated file read via TxF. An existing file is opened within a transaction for reading. TxF enforces `ERROR_SHARING_VIOLATION` on concurrent non-transacted writers (stronger than snapshot isolation; the lock is exclusive). File contents are output via `BeaconOutput`, then the transaction is rolled back.

## Telemetry

### ETW-TI kernel events

| Event | Status |
|-------|--------|
| All ETW-TI events | Zero. `NtCreateTransaction`, `NtCommitTransaction`, `NtRollbackTransaction` are KTM operations, not memory/thread operations. No cross-process handles, no remote memory, no thread manipulation. |

### Minifilter IRPs

| IRP | Stash (mode 0) | Ghost (mode 1) | Retrieve (mode 2) |
|-----|----------------|-----------------|---------------------|
| `IRP_MJ_CREATE` | Visible from calling process | Visible from calling process | Visible from calling process |
| `IRP_MJ_WRITE` | Visible to minifilters; contents not committed to the file until commit | Visible to minifilters; rolled back, never committed | None |
| `IRP_MJ_READ` | None | Read through transacted handle; visible to minifilters | Read through transacted handle; visible to minifilters |

### Kernel callbacks

None. No process creation, no thread creation, no handle to other processes.

### Handle access masks

| Handle | Access |
|--------|--------|
| Transaction | `TRANSACTION_ALL_ACCESS` (via `ktmw32.dll!CreateTransaction`) |
| File (write) | `GENERIC_READ \| GENERIC_WRITE` (via `CreateFileTransactedW`) |
| File (read) | `GENERIC_READ` (via `CreateFileTransactedW`) |

### User-mode hook evasion

- NT syscalls for I/O and transaction lifecycle (`NtCommitTransaction`, `NtRollbackTransaction`, `NtWriteFile`, `NtReadFile`, `NtQueryInformationFile`, `NtClose`) dispatched via Hell's Hall SSN resolution + indirect `syscall;ret` gadget + return-address spoofing.
- Transaction creation via `ktmw32.dll!CreateTransaction` and file creation via `kernel32.dll!CreateFileTransactedW`, both resolved via DJB2 hash walk from the PEB module list (zero string residue). Called as Win32 function pointers. `ktmw32.dll` loaded via stack-constructed name string and unloaded after the operation.
- Heap APIs (`RtlAllocateHeap`, `RtlFreeHeap`, `GetProcessHeap`) resolved via PEB walk + DJB2 hash.

### Detection surface

- `IRP_MJ_CREATE` for the target file is visible from the calling process context. Use paths that blend into the target environment.
- KTM transaction creation is observable via ETW (non-TI) KTM provider. TxF is a deprecated but standard Windows component used by MSDTC, SQL Server, and application installers.
- `ktmw32.dll` load event is visible via module-load notifications. KTM is a standard Windows component, so the load blends in. The DLL is unloaded after the operation completes.
- Ghost mode (mode 1): the file never appears in the directory listing and the MFT entry is rolled back, but this is not a zero-artifact operation: TxF journals the transaction under `$Extend\$RmMetadata\$Txf` and in `$LogFile`, and the write and read I/O is visible to minifilters while the transaction is live.
- Stash mode (mode 0): the file materializes atomically on commit, so non-transacted readers never see a partial write. A minifilter still observes the write I/O as it is dispatched.
- Retrieve mode (mode 2): exclusive read lock prevents file tampering by non-transacted processes during read.
- No Sigma rules map to TxF transaction creation as a data staging technique.

## Build

```
make            # -> txf_stash.x64.o
make verify     # check for CRT helpers, DFR symbols, sensitive strings
make test       # standalone .exe for debugger testing
```

Requires `x86_64-w64-mingw32-gcc` (MinGW-w64 cross toolchain).

## Usage

```
# Stash (atomic write to file via TxF commit)
inline-execute txf_stash.x64.o 0 C:\Users\target\AppData\Local\Temp\data.tmp <binary_data>

# Ghost (in-transaction staging -- data returned via output, file never commits)
inline-execute txf_stash.x64.o 1 C:\Users\target\AppData\Local\Temp\ghost.tmp <binary_data>

# Retrieve (isolated read of existing file)
inline-execute txf_stash.x64.o 2 C:\Users\target\AppData\Local\Temp\data.tmp
```

Aggressor:

```
# Stash
$data = readb("payload.bin");
bof_pack($bid, "szb", 0, $path, $data);

# Ghost
bof_pack($bid, "szb", 1, $ghostpath, $data);

# Retrieve
bof_pack($bid, "sz", 2, $path);
```

Args:
1. `short` -- mode: 0 = stash (atomic write), 1 = ghost (in-transaction staging), 2 = retrieve (isolated read)
2. `z-string` -- file path (absolute DOS path, e.g. `C:\Users\target\AppData\Local\Temp\data.tmp`)
3. `b-binary` -- payload data (mode 0 and 1 only)

Output:
- Stash: `S <bytes_written>`
- Ghost: raw payload via `BeaconOutput`, then `G <bytes_roundtripped>`
- Retrieve: raw file contents via `BeaconOutput`, then `R <bytes_read>`

## OPSEC notes

- Zero NTDLL$/KERNEL32$ DFR symbols in the COFF. All APIs resolved via PEB walk + DJB2 hash.
- Zero plaintext API or DLL name strings in the binary. `ktmw32.dll` name constructed on the stack at runtime.
- `objcopy --strip-unneeded` applied to all build outputs.
- API table and syscall entries zeroed after use to prevent memory residue scanning.
- `ktmw32.dll` loaded via `LoadLibraryW` (stack-constructed name) and unloaded via `FreeLibrary` after operation completes.
- File creation (`IRP_MJ_CREATE`) is unavoidable. Use paths that blend into the target environment.
- Write I/O within a transaction is isolated from non-transacted readers until commit; a minifilter still sees the write I/O as it is dispatched.
- Ghost mode leaves no committed file after rollback, but TxF still journals the transaction (`$Extend\$RmMetadata\$Txf`, `$LogFile`).
- Works as standard user (non-elevated) in any directory with write access.


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
