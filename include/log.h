/*
 * The Qubes OS Project, http://www.qubes-os.org
 *
 * Copyright (c) Invisible Things Lab
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 *
 */

#pragma once
#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef WINDOWSUTILS_EXPORTS
#    define WINDOWSUTILS_API __declspec(dllexport)
#else
#    define WINDOWSUTILS_API __declspec(dllimport)
#endif

// To override CRT's perror definition.
#define _CRT_PERROR_DEFINED

// Underscore functions are meant for internal use.

// Registry config value: Log directory.
#define LOG_CONFIG_PATH_VALUE L"LogDir"

// Registry config value: Log level.
#define LOG_CONFIG_LEVEL_VALUE L"LogLevel"

// Registry config value: Log retention time (seconds).
#define LOG_CONFIG_RETENTION_VALUE L"LogRetention"

// Registry config value: Flush the log file after every line.
#define LOG_CONFIG_FLUSH_VALUE L"LogSafeFlush"

// Size of internal buffer in WCHARs.
#define LOG_MAX_MESSAGE_LENGTH 65536

// Logs older than this (seconds) will be deleted (default value - 7 days).
#define LOG_DEFAULT_RETENTION_TIME (7*24*60*60ULL)

// Default log directory (prepend "%SYSTEMDRIVE%\")
#define LOG_DEFAULT_DIR L"Qubes Logs"

// Verbosity levels.
enum
{
    LOG_LEVEL_ERROR = 1,    // non-continuable error resulting in process termination
    LOG_LEVEL_WARNING = 2,  // exceptional condition, but continuable
    LOG_LEVEL_INFO = 3,     // significant but not erroneous event
    LOG_LEVEL_DEBUG = 4,    // logging internal state
    LOG_LEVEL_VERBOSE = 5   // extremely detailed information: entry/exit of all functions etc.
};

#define LOG_LEVEL_MIN       LOG_LEVEL_ERROR
#define LOG_LEVEL_MAX       LOG_LEVEL_VERBOSE
#define LOG_LEVEL_DEFAULT   LOG_LEVEL_INFO

// Use the log directory and log level from registry config.
// If logName is NULL, use current executable as name.
WINDOWSUTILS_API
DWORD LogInitDefault(IN const WCHAR *logName OPTIONAL);

// The private volume's log directory: the rule's second step (docs/ADR-logging.md 1).
#define LOG_PRIVATE_DIR L"Q:\\Qubes Logs"
// The longest note LogGetDirectory writes, in characters.
#define LOG_DIR_NOTE_MAX 1024

// Formats the log file path and calls LogStart. logDir is the configured directory (NULL = the
// registry LogDir for logName); the directory used is chosen by the one rule, as LogGetDirectory
// describes, and a fallback is the first line of the file.
WINDOWSUTILS_API
void LogInit(IN const WCHAR *logDir OPTIONAL, IN const WCHAR *logName);

// THE ONE LOG DIRECTORY (docs/ADR-logging.md 1), for a writer that does not log through LogInit: the
// registry LogDir read for logName (the module key first, then the root; NULL reads the root), else
// LOG_PRIVATE_DIR, else <SystemDrive>\Qubes Logs - the first that exists or can be made. On ERROR_SUCCESS
// dir holds it. note (optional, LOG_DIR_NOTE_MAX is enough) gets every step that failed and where the log
// goes, which the writer puts first in that directory, or "" when the registry value held.
WINDOWSUTILS_API
DWORD LogGetDirectory(IN const WCHAR *logName OPTIONAL, OUT WCHAR *dir, IN DWORD cchDir, OUT WCHAR *note OPTIONAL, IN DWORD cchNote);

// If logfilePath is NULL, use stderr.
WINDOWSUTILS_API
void LogStart(IN const WCHAR *logfilePath OPTIONAL);

// Explicitly set verbosity level.
WINDOWSUTILS_API
void LogSetLevel(IN int level);

// Get current verbosity level.
WINDOWSUTILS_API
int LogGetLevel(void);

// OUR APPLICATION-LOG SOURCE. The installer registers it (Install-QwtImproved.ps1 Register-QwtEventSource) with the
// .NET Framework's EventLogMessages.dll, whose every message renders "%1", so the first string is the text. The
// agent's supervisors write 4001-4004 (a child died) and 4011-4014 (a child ended with the session) under it
// (agent include/deathevent.h). guest/qwt-report-death.ps1 reports 4001-4004 and the two ids below to dom0;
// 4011-4014 are recorded and not reported.
#define LOG_APPEVENT_SOURCE L"Qubes Windows Tools"
// The qrexec agent's connection table is full: calls are stuck and no longer tracked (ADR-qrexec 3, point 1).
#define LOG_APPEVENT_QREXEC_TABLE_FULL      4021
// A pipe server dropped a client it had no memory or no thread for (ADR-qrexec 3, point 2).
#define LOG_APPEVENT_PIPE_CLIENT_DROPPED    4022

// Writes ONE Application-log record of LOG_APPEVENT_SOURCE, at ERROR, the first time in a boot that any process
// calls this with eventId, and nothing on every later call in that boot. "First in a boot" is the creation of a
// volatile registry key (HKLM\SOFTWARE\Invisible Things Lab\Qubes Tools\AppEventThisBoot\<id>), which the kernel
// discards at shutdown and which exactly one caller can create. The strings: %1 text, %2 this module's log name,
// %3 its pid, %4 detail. A record the Event Log refuses gives up the claim, so the next call tries again. When the
// key can be neither created nor opened, the record is written once per process instead. One process writes an id
// at most once a boot, whichever way. Every failure is one error line; the caller's last error is left as it was.
// It calls the registry and the Event Log service: call it with no lock held. Returns TRUE iff this call wrote it.
WINDOWSUTILS_API
BOOL LogAppEventFirstInBoot(IN DWORD eventId, IN const WCHAR *text, IN const WCHAR *detail OPTIONAL);

// For a process about to power the qube off: every ERROR line is also copied to the qube's PV console, which dom0
// logs outside the qube, and a line the console did not take yet (at boot it starts after our services) is queued.
// This waits at most timeoutMs, retrying every 100 ms, for the console to take what is queued, then returns. It
// returns at once when nothing is queued. Call it with no lock held, after the last ERROR line.
WINDOWSUTILS_API
void LogConsoleDrain(IN DWORD timeoutMs);

// Enter the global logger lock (use with *raw macros).
WINDOWSUTILS_API
void LogLock();

// Leave the global logger lock (use with *raw macros).
WINDOWSUTILS_API
void LogUnlock();

WINDOWSUTILS_API
void _LogFormat(IN int level, IN BOOL raw, IN const char *functionName, IN const WCHAR *format, ...);
// *raw macros omit the timestamp, function name prefix, don't append newlines automatically and assume the logger lock is held.

// Microsoft compilers define __FUNCTION__ as a string literal.
// This is better than the C standard which defines __func__ as a char[] variable,
// but we need this to compile with GCC...

// Helpers to not need to stick TEXT everywhere...
#define LogVerbose(format, ...)     _LogFormat(LOG_LEVEL_VERBOSE, FALSE, __FUNCTION__, L##format, ##__VA_ARGS__)
#define LogVerboseRaw(format, ...)  _LogFormat(LOG_LEVEL_VERBOSE,  TRUE,         NULL, L##format, ##__VA_ARGS__)

#define LogDebug(format, ...)       _LogFormat(LOG_LEVEL_DEBUG,   FALSE, __FUNCTION__, L##format, ##__VA_ARGS__)
#define LogDebugRaw(format, ...)    _LogFormat(LOG_LEVEL_DEBUG,    TRUE,         NULL, L##format, ##__VA_ARGS__)

#define LogInfo(format, ...)        _LogFormat(LOG_LEVEL_INFO,    FALSE, __FUNCTION__, L##format, ##__VA_ARGS__)
#define LogInfoRaw(format, ...)     _LogFormat(LOG_LEVEL_INFO,     TRUE,         NULL, L##format, ##__VA_ARGS__)

#define LogWarning(format, ...)     _LogFormat(LOG_LEVEL_WARNING, FALSE, __FUNCTION__, L##format, ##__VA_ARGS__)
#define LogWarningRaw(format, ...)  _LogFormat(LOG_LEVEL_WARNING,  TRUE,         NULL, L##format, ##__VA_ARGS__)

#define LogError(format, ...)       _LogFormat(LOG_LEVEL_ERROR,   FALSE, __FUNCTION__, L##format, ##__VA_ARGS__)
#define LogErrorRaw(format, ...)    _LogFormat(LOG_LEVEL_ERROR,    TRUE,         NULL, L##format, ##__VA_ARGS__)

// Returns last error code.
WINDOWSUTILS_API
DWORD _win_perror(IN const char *functionName, IN const WCHAR *prefix);
#define win_perror(prefix) _win_perror(__FUNCTION__, L##prefix)

WINDOWSUTILS_API
DWORD _win_perror2(IN const char *functionName, IN DWORD errorCode, IN const WCHAR *prefix);
#define win_perror2(error, prefix) _win_perror2(__FUNCTION__, error, L##prefix)

// hex_dump only logs if DEBUG is defined.
// You can define LOG_NO_HEX_DUMP to disable it even in DEBUG build (it can generate massive log files).
WINDOWSUTILS_API
void _hex_dump(IN const WCHAR *desc, IN const void *addr, IN int len);
#if (defined(DEBUG) || defined(_DEBUG)) && !defined(LOG_NO_HEX_DUMP)
#define hex_dump(desc, addr, len) _hex_dump(L##desc, addr, len)
#else
#define hex_dump(desc, addr, len)
#endif

// Flush pending data to the log file.
WINDOWSUTILS_API
void LogFlush(void);

#ifdef __cplusplus
}
#endif
