// findmidi — find out what's holding your MIDI ports on Windows.
//
// Windows exposes MIDI input ports through the legacy MME/WinMM API, which
// grabs each input port *exclusively*: one process at a time. When Bitwig (or
// anything else) can't open a port it already owns elsewhere, WinMM reports the
// misleading MMSYSERR_NOMEM — "not enough memory" — even though the real cause
// is that another process is holding the port open.
//
// Unfortunately the OS does not surface "which PID owns MIDI port N" through any
// documented API; the lock lives inside winmm.dll / wdmaud.sys. So this tool
// works the only way that reliably does:
//
//   1. Enumerate the MIDI input/output devices so you can see what's present.
//   2. Scan every process's open handles for references to the audio driver
//      stack (wdmaud, ksuser, the KS \Device\ audio nodes, mmdevapi) and to a
//      built-in list of known MIDI-grabbing executables, then report the
//      offending PIDs with enough context to act on.
//
// The handle scan uses NtQuerySystemInformation and NtQueryObject to enumerate
// and inspect handles across all processes directly via syscalls, without
// requiring any external tools like Sysinternals handle64.exe.
//
// Build (on or for Windows):
//   GOOS=windows GOARCH=amd64 go build -o findmidi.exe
//
// Run from an elevated (Administrator) prompt for best results — handle
// enumeration of other users' processes needs it:
//   findmidi.exe
//
//go:build windows

package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// ---------------------------------------------------------------------------
// MIDI device enumeration via winmm.dll
// ---------------------------------------------------------------------------

var (
	winmm             = syscall.NewLazyDLL("winmm.dll")
	procMidiInGetNum  = winmm.NewProc("midiInGetNumDevs")
	procMidiInGetDev  = winmm.NewProc("midiInGetDevCapsW")
	procMidiOutGetNum = winmm.NewProc("midiOutGetNumDevs")
	procMidiOutGetDev = winmm.NewProc("midiOutGetDevCapsW")
	procMidiInOpen    = winmm.NewProc("midiInOpen")
	procMidiInClose   = winmm.NewProc("midiInClose")
)

const maxPNameLen = 32 // MAXPNAMELEN from mmsyscom.h

// MIDIINCAPSW mirrors the Win32 struct (with the szPname[MAXPNAMELEN] field).
type midiInCapsW struct {
	MID       uint16
	PID       uint16
	DriverVer uint32
	PName     [maxPNameLen]uint16
	Support   uint32
}

// MIDIOUTCAPSW mirrors the Win32 struct.
type midiOutCapsW struct {
	MID         uint16
	PID         uint16
	DriverVer   uint32
	PName       [maxPNameLen]uint16
	Technology  uint16
	Voices      uint16
	Notes       uint16
	ChannelMask uint16
	Support     uint32
}

const (
	mmsyserrNoError   = 0
	mmsyserrAllocated = 4 // MIDIERR / MMSYSERR_ALLOCATED: device already in use
	mmsyserrNoMem     = 7 // MMSYSERR_NOMEM: the misleading "not enough memory"
)

func mmErrText(code uintptr) string {
	switch code {
	case mmsyserrNoError:
		return "OK (port is currently free)"
	case mmsyserrAllocated:
		return "ALLOCATED — already opened by another process"
	case mmsyserrNoMem:
		return "NOMEM — the 'not enough memory' error Bitwig shows (port is held)"
	default:
		return fmt.Sprintf("error code %d", code)
	}
}

type midiInDevice struct {
	Index int
	Name  string
}

func listMidiInputs() []midiInDevice {
	n, _, _ := procMidiInGetNum.Call()
	devs := make([]midiInDevice, 0, n)
	for i := 0; i < int(n); i++ {
		var caps midiInCapsW
		ret, _, _ := procMidiInGetDev.Call(
			uintptr(i),
			uintptr(unsafe.Pointer(&caps)),
			unsafe.Sizeof(caps),
		)
		if ret != mmsyserrNoError {
			continue
		}
		devs = append(devs, midiInDevice{
			Index: i,
			Name:  syscall.UTF16ToString(caps.PName[:]),
		})
	}
	return devs
}

func listMidiOutputs() []string {
	n, _, _ := procMidiOutGetNum.Call()
	names := make([]string, 0, n)
	for i := 0; i < int(n); i++ {
		var caps midiOutCapsW
		ret, _, _ := procMidiOutGetDev.Call(
			uintptr(i),
			uintptr(unsafe.Pointer(&caps)),
			unsafe.Sizeof(caps),
		)
		if ret != mmsyserrNoError {
			continue
		}
		names = append(names, syscall.UTF16ToString(caps.PName[:]))
	}
	return names
}

// probePort tries to open then immediately close a MIDI input port. If the open
// fails with ALLOCATED/NOMEM, the port is being held by some other process —
// exactly the situation we want to detect. This is non-destructive: we never
// start input, and we close any handle we manage to open.
func probePort(index int) uintptr {
	var handle uintptr
	ret, _, _ := procMidiInOpen.Call(
		uintptr(unsafe.Pointer(&handle)),
		uintptr(index),
		0, // no callback
		0, // no callback instance
		0, // CALLBACK_NULL
	)
	if ret == mmsyserrNoError && handle != 0 {
		procMidiInClose.Call(handle)
	}
	return ret
}

// ---------------------------------------------------------------------------
// Handle scan via NtQuerySystemInformation / NtQueryObject (direct syscalls)
// ---------------------------------------------------------------------------

var (
	modntdll    = syscall.NewLazyDLL("ntdll.dll")
	modkernel32 = syscall.NewLazyDLL("kernel32.dll")

	procNtQuerySystemInformation   = modntdll.NewProc("NtQuerySystemInformation")
	procNtQueryObject              = modntdll.NewProc("NtQueryObject")
	procOpenProcess                = modkernel32.NewProc("OpenProcess")
	procDuplicateHandle            = modkernel32.NewProc("DuplicateHandle")
	procQueryFullProcessImageNameW = modkernel32.NewProc("QueryFullProcessImageNameW")
	procGetFileType                = modkernel32.NewProc("GetFileType")
)

const (
	systemExtendedHandleInformation = 64
	objectNameInformation           = 1
	objectTypeInformation           = 2

	processQueryLimitedInformation = 0x1000
	processDupHandle               = 0x0040
	duplicateSameAccess            = 0x00000002

	statusInfoLengthMismatch = 0xC0000004
	statusBufferTooSmall     = 0xC0000023

	fileTypePipe = 3 // FILE_TYPE_PIPE — GetFileType return value for named pipes
)

// systemHandleTableEntryInfoEx mirrors the undocumented
// SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX structure returned by
// NtQuerySystemInformation(SystemExtendedHandleInformation).
type systemHandleTableEntryInfoEx struct {
	Object                uintptr
	UniqueProcessId       uintptr
	HandleValue           uintptr
	GrantedAccess         uint32
	CreatorBackTraceIndex uint16
	ObjectTypeIndex       uint16
	HandleAttributes      uint32
	Reserved              uint32
}

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        uintptr
}

// Substrings that, when found in a handle path, strongly suggest the owning
// process is touching the audio/MIDI driver stack.
var audioHandleNeedles = []string{
	`\Device\WdmAud`, // wdmaud.sys — the WDM audio driver MME rides on
	`wdmaud`,
	`ksuser`, // kernel streaming user-mode lib
	`\Device\KMIXER`,
	`mmdevapi`,
	`AudioEndpointBuilder`,
	`MMDevices`,
	`{2eef81be-33fa-4800-9670-1cd474972c3f}`, // MIDI device interface class GUID
	`\Device\00000`,                          // generic KS audio device nodes (best-effort)
}

// Executables commonly known to grab MIDI ports on startup. Matching is on the
// process image name, case-insensitive.
var knownMidiHogs = []string{
	"bitwig", "ableton", "live", "flstudio", "cubase", "reaper", "studio one",
	"studioone", "renoise", "bitwigstudio",
	"kompletekontrol", "komplete kontrol", "nativeaccess", "ni hardware agent",
	"midi-ox", "midiox", "loopmidi", "midiberry", "rtpmidi",
	"mixxx", "traktor", "serato", "rekordbox",
	"discord", "obs", "obs64", "chrome", "msedge", "firefox", // Web MIDI hosts
}

type handleHit struct {
	PID     string
	Process string
	Detail  string // what matched (handle path or "image name match")
}

// querySystemHandles enumerates all open handles across all processes using
// NtQuerySystemInformation(SystemExtendedHandleInformation).
func querySystemHandles() ([]systemHandleTableEntryInfoEx, error) {
	bufSize := uint32(4 * 1024 * 1024) // start with 4 MB
	for {
		buf := make([]byte, bufSize)
		var returnLen uint32
		ret, _, _ := procNtQuerySystemInformation.Call(
			systemExtendedHandleInformation,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(bufSize),
			uintptr(unsafe.Pointer(&returnLen)),
		)
		status := uint32(ret)
		if status == statusInfoLengthMismatch || status == statusBufferTooSmall {
			bufSize = returnLen + 4*1024*1024 // extra headroom
			continue
		}
		if status != 0 {
			return nil, fmt.Errorf("NtQuerySystemInformation failed: 0x%08X", status)
		}

		// Header: NumberOfHandles (uintptr) + Reserved (uintptr) = 16 bytes on amd64.
		numHandles := *(*uintptr)(unsafe.Pointer(&buf[0]))
		entrySize := unsafe.Sizeof(systemHandleTableEntryInfoEx{})
		const headerSize = 16

		entries := make([]systemHandleTableEntryInfoEx, numHandles)
		for i := uintptr(0); i < numHandles; i++ {
			offset := headerSize + i*entrySize
			entries[i] = *(*systemHandleTableEntryInfoEx)(unsafe.Pointer(&buf[offset]))
		}
		return entries, nil
	}
}

// readUnicodeString extracts a Go string from a UNICODE_STRING whose Buffer
// points into an already-allocated output buffer from an NT API call.
func readUnicodeString(us *unicodeString) string {
	if us.Length == 0 || us.Buffer == 0 {
		return ""
	}
	n := int(us.Length / 2)
	s := make([]uint16, n)
	for i := 0; i < n; i++ {
		s[i] = *(*uint16)(unsafe.Pointer(us.Buffer + uintptr(i)*2))
	}
	return syscall.UTF16ToString(s)
}

// queryObjectType returns the kernel object type name (e.g. "File", "Key",
// "Section") for a duplicated handle. This queries object header metadata and
// does not perform I/O, so it never hangs.
func queryObjectType(handle syscall.Handle) string {
	buf := make([]byte, 4096)
	var returnLen uint32
	ret, _, _ := procNtQueryObject.Call(
		uintptr(handle),
		objectTypeInformation,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&returnLen)),
	)
	if uint32(ret) != 0 {
		return ""
	}
	return readUnicodeString((*unicodeString)(unsafe.Pointer(&buf[0])))
}

// queryObjectNameDirect queries the name of a non-File kernel object (Key,
// Section, Event, etc.). These calls don't perform I/O and return immediately.
func queryObjectNameDirect(handle syscall.Handle) string {
	buf := make([]byte, 4096)
	var returnLen uint32
	ret, _, _ := procNtQueryObject.Call(
		uintptr(handle),
		objectNameInformation,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&returnLen)),
	)
	if uint32(ret) != 0 {
		return ""
	}
	return readUnicodeString((*unicodeString)(unsafe.Pointer(&buf[0])))
}

// queryObjectNameWithTimeout queries the name of a File handle. NtQueryObject
// can hang indefinitely on certain File handles (synchronous I/O handles held
// by another thread, etc.). We run it in a goroutine with a short timeout.
// The goroutine takes ownership of the handle and closes it when NtQueryObject
// returns, so the handle is never leaked even on timeout.
func queryObjectNameWithTimeout(handle syscall.Handle) (name string, timedOut bool) {
	ch := make(chan string, 1)
	go func() {
		defer syscall.CloseHandle(handle)
		buf := make([]byte, 4096)
		var returnLen uint32
		ret, _, _ := procNtQueryObject.Call(
			uintptr(handle),
			objectNameInformation,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			uintptr(unsafe.Pointer(&returnLen)),
		)
		if uint32(ret) != 0 {
			ch <- ""
			return
		}
		ch <- readUnicodeString((*unicodeString)(unsafe.Pointer(&buf[0])))
	}()

	select {
	case s := <-ch:
		return s, false
	case <-time.After(100 * time.Millisecond):
		return "", true
	}
}

// getProcessName returns the executable filename for a process handle opened
// with PROCESS_QUERY_LIMITED_INFORMATION.
func getProcessName(procHandle syscall.Handle) string {
	var buf [260]uint16
	size := uint32(len(buf))
	ret, _, _ := procQueryFullProcessImageNameW.Call(
		uintptr(procHandle),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if ret == 0 {
		return ""
	}
	fullPath := syscall.UTF16ToString(buf[:size])
	if idx := strings.LastIndexAny(fullPath, `\/`); idx >= 0 {
		return fullPath[idx+1:]
	}
	return fullPath
}

// runHandleScan enumerates all handles system-wide, duplicates each into our
// process, queries its type and name, and matches against audio/MIDI indicators.
func runHandleScan() ([]handleHit, error) {
	fmt.Println("  Enumerating system handles...")
	entries, err := querySystemHandles()
	if err != nil {
		return nil, err
	}

	myPID := uintptr(os.Getpid())
	self, _ := syscall.GetCurrentProcess()

	// Per-PID cache of process handle and image name.
	type procInfo struct {
		handle syscall.Handle
		name   string
		failed bool
	}
	procs := map[uintptr]*procInfo{}
	defer func() {
		for _, p := range procs {
			if p.handle != 0 {
				syscall.CloseHandle(p.handle)
			}
		}
	}()

	// Cache: ObjectTypeIndex → type name (e.g. "File", "Key").
	typeNames := map[uint16]string{}
	// Track which PIDs we've already emitted a "known MIDI hog" hit for.
	checkedHog := map[uintptr]bool{}

	var hits []handleHit
	total := len(entries)
	nextReport := total / 10

	fmt.Printf("  Scanning %d handles...\n", total)

	for idx := range entries {
		if idx == nextReport {
			pct := (idx * 100) / total
			fmt.Printf("  ...%d%%\n", pct)
			nextReport += total / 10
		}

		e := &entries[idx]
		pid := e.UniqueProcessId
		if pid == myPID || pid == 0 || pid == 4 {
			continue
		}

		// Open / cache process handle.
		pi := procs[pid]
		if pi == nil {
			pi = &procInfo{}
			h, _, _ := procOpenProcess.Call(
				processDupHandle|processQueryLimitedInformation,
				0,
				uintptr(pid),
			)
			if h == 0 {
				pi.failed = true
			} else {
				pi.handle = syscall.Handle(h)
				pi.name = getProcessName(pi.handle)
			}
			procs[pid] = pi
		}
		if pi.failed {
			continue
		}

		// Known MIDI hog check (once per PID).
		if !checkedHog[pid] {
			checkedHog[pid] = true
			if pi.name != "" && matchesAny(pi.name, knownMidiHogs) {
				hits = append(hits, handleHit{
					PID:     fmt.Sprintf("%d", pid),
					Process: pi.name,
					Detail:  "known MIDI-using application (image name match)",
				})
			}
		}

		// Duplicate handle into our process so we can inspect it.
		var dup syscall.Handle
		ret, _, _ := procDuplicateHandle.Call(
			uintptr(pi.handle),
			e.HandleValue,
			uintptr(self),
			uintptr(unsafe.Pointer(&dup)),
			0, 0,
			duplicateSameAccess,
		)
		if ret == 0 {
			continue
		}

		// Resolve object type (cached by ObjectTypeIndex).
		typeName, known := typeNames[e.ObjectTypeIndex]
		if !known {
			typeName = queryObjectType(dup)
			typeNames[e.ObjectTypeIndex] = typeName
		}

		// Query object name — File handles need a timeout because
		// NtQueryObject can hang on synchronous I/O handles.
		var name string
		if typeName == "File" {
			// Skip pipes — they are the primary cause of NtQueryObject hangs.
			ft, _, _ := procGetFileType.Call(uintptr(dup))
			if ft == fileTypePipe {
				syscall.CloseHandle(dup)
				continue
			}
			// queryObjectNameWithTimeout takes ownership of dup and closes it.
			name, _ = queryObjectNameWithTimeout(dup)
		} else {
			name = queryObjectNameDirect(dup)
			syscall.CloseHandle(dup)
		}

		if name != "" && matchesAny(name, audioHandleNeedles) {
			hits = append(hits, handleHit{
				PID:     fmt.Sprintf("%d", pid),
				Process: pi.name,
				Detail:  "audio/MIDI handle: " + name,
			})
		}
	}

	return dedupeHits(hits), nil
}

func matchesAny(s string, needles []string) bool {
	ls := strings.ToLower(s)
	for _, n := range needles {
		if strings.Contains(ls, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

func dedupeHits(in []handleHit) []handleHit {
	seen := map[string]bool{}
	var out []handleHit
	for _, h := range in {
		key := h.PID + "|" + h.Detail
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Process != out[j].Process {
			return out[i].Process < out[j].Process
		}
		return out[i].PID < out[j].PID
	})
	return out
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	skipHandles := flag.Bool("no-handles", false, "skip the handle scan; only enumerate and probe devices")
	flag.Parse()

	fmt.Println("=== MIDI input devices ===")
	ins := listMidiInputs()
	if len(ins) == 0 {
		fmt.Println("  (none detected)")
	}
	var held []midiInDevice
	for _, d := range ins {
		ret := probePort(d.Index)
		status := mmErrText(ret)
		fmt.Printf("  [%d] %-40s %s\n", d.Index, d.Name, status)
		if ret == mmsyserrAllocated || ret == mmsyserrNoMem {
			held = append(held, d)
		}
	}

	fmt.Println("\n=== MIDI output devices ===")
	outs := listMidiOutputs()
	if len(outs) == 0 {
		fmt.Println("  (none detected)")
	}
	for i, name := range outs {
		fmt.Printf("  [%d] %s\n", i, name)
	}

	if len(held) > 0 {
		fmt.Println("\n!!! The following input ports are currently HELD by another process:")
		for _, d := range held {
			fmt.Printf("    [%d] %s\n", d.Index, d.Name)
		}
	} else {
		fmt.Println("\nAll MIDI input ports opened cleanly right now — nothing is holding them at this moment.")
		fmt.Println("(If Bitwig fails intermittently at startup, run this the moment the error appears.)")
	}

	if *skipHandles {
		return
	}

	fmt.Println("\n=== Scanning processes for audio/MIDI handles ===")

	hits, err := runHandleScan()
	if err != nil {
		fmt.Printf("  handle scan failed: %v\n", err)
		fmt.Println("  Try running this program as Administrator.")
		return
	}
	if len(hits) == 0 {
		fmt.Println("  No processes with obvious audio/MIDI handles were found.")
		fmt.Println("  The holder may be a service or driver not visible without elevation —")
		fmt.Println("  re-run as Administrator. A reboot reliably clears a stuck port.")
		return
	}

	fmt.Println("  Candidate processes touching the audio/MIDI stack:")
	curProc := ""
	for _, h := range hits {
		if h.Process != curProc {
			curProc = h.Process
			fmt.Printf("\n  • %s (PID %s)\n", h.Process, h.PID)
		}
		fmt.Printf("      - %s\n", h.Detail)
	}

	fmt.Println("\nWhat to do:")
	fmt.Println("  1. Identify the process above that isn't your host (e.g. a controller")
	fmt.Println("     editor, Komplete Kontrol agent, a browser tab using Web MIDI,")
	fmt.Println("     Discord/OBS, or a leftover crashed DAW instance).")
	fmt.Println("  2. Close it, or end it in Task Manager by its PID, then reopen Bitwig.")
	fmt.Println("  3. If it relaunches at boot, disable it in Task Manager → Startup.")
	fmt.Println("  4. To let multiple apps share a port, use a multi-client / virtual")
	fmt.Println("     MIDI layer (loopMIDI + MIDIberry, or a multi-client driver).")
}
