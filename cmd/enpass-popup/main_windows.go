//go:build windows
// +build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"
	"unsafe"

	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/hazcod/enpass-cli/pkg/unlock"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")

	pRegisterClassExW     = user32.NewProc("RegisterClassExW")
	pCreateWindowExW      = user32.NewProc("CreateWindowExW")
	pDestroyWindow        = user32.NewProc("DestroyWindow")
	pDefWindowProcW       = user32.NewProc("DefWindowProcW")
	pGetMessageW          = user32.NewProc("GetMessageW")
	pTranslateMessage     = user32.NewProc("TranslateMessage")
	pDispatchMessageW     = user32.NewProc("DispatchMessageW")
	pPostQuitMessage      = user32.NewProc("PostQuitMessage")
	pShowWindow           = user32.NewProc("ShowWindow")
	pUpdateWindow         = user32.NewProc("UpdateWindow")
	pSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	pSetFocus             = user32.NewProc("SetFocus")
	pMoveWindow           = user32.NewProc("MoveWindow")
	pGetWindowTextW       = user32.NewProc("GetWindowTextW")
	pGetWindowTextLengthW = user32.NewProc("GetWindowTextLengthW")
	pSetWindowTextW       = user32.NewProc("SetWindowTextW")
	pSendMessageW         = user32.NewProc("SendMessageW")
	pRegisterHotKey       = user32.NewProc("RegisterHotKey")
	pUnregisterHotKey     = user32.NewProc("UnregisterHotKey")
	pGetKeyState          = user32.NewProc("GetKeyState")
	pLoadIconW            = user32.NewProc("LoadIconW")
	pLoadCursorW          = user32.NewProc("LoadCursorW")
	pGetSystemMetrics     = user32.NewProc("GetSystemMetrics")
	pGetSysColorBrush     = user32.NewProc("GetSysColorBrush")
	pSetWindowLongPtrW    = user32.NewProc("SetWindowLongPtrW")
	pCallWindowProcW      = user32.NewProc("CallWindowProcW")
	pGetCursorPos         = user32.NewProc("GetCursorPos")
	pCreatePopupMenu      = user32.NewProc("CreatePopupMenu")
	pAppendMenuW          = user32.NewProc("AppendMenuW")
	pTrackPopupMenu       = user32.NewProc("TrackPopupMenu")
	pDestroyMenu          = user32.NewProc("DestroyMenu")
	pPostMessageW         = user32.NewProc("PostMessageW")
	pSetTimer             = user32.NewProc("SetTimer")
	pKillTimer            = user32.NewProc("KillTimer")
	pOpenClipboard        = user32.NewProc("OpenClipboard")
	pEmptyClipboard       = user32.NewProc("EmptyClipboard")
	pSetClipboardData     = user32.NewProc("SetClipboardData")
	pCloseClipboard       = user32.NewProc("CloseClipboard")
	pMessageBoxW          = user32.NewProc("MessageBoxW")
	pIsWindow             = user32.NewProc("IsWindow")
	pEnableWindow         = user32.NewProc("EnableWindow")
	pGetDlgItem           = user32.NewProc("GetDlgItem")
	pEndDialog            = user32.NewProc("EndDialog")
	pGetParent            = user32.NewProc("GetParent")
	pSetActiveWindow      = user32.NewProc("SetActiveWindow")
	pGetActiveWindow      = user32.NewProc("GetActiveWindow")
	pSetWindowPos         = user32.NewProc("SetWindowPos")
	pFindWindowW          = user32.NewProc("FindWindowW")
	pGetWindowLongPtrW    = user32.NewProc("GetWindowLongPtrW")
	pShowCursor           = user32.NewProc("ShowCursor")
	pGetClientRect        = user32.NewProc("GetClientRect")
	pSendDlgItemMessageW  = user32.NewProc("SendDlgItemMessageW")
	pIsDialogMessageW     = user32.NewProc("IsDialogMessageW")
	pGetForegroundWindow  = user32.NewProc("GetForegroundWindow")
	pSetWindowTextA       = user32.NewProc("SetWindowTextA")
	pCharUpperBuffW       = user32.NewProc("CharUpperBuffW")
	pGetModuleHandleW     = kernel32.NewProc("GetModuleHandleW")
	pGlobalAlloc          = kernel32.NewProc("GlobalAlloc")
	pGlobalLock           = kernel32.NewProc("GlobalLock")
	pGlobalUnlock         = kernel32.NewProc("GlobalUnlock")
	pCreateMutexW         = kernel32.NewProc("CreateMutexW")
	pCreateFontW          = gdi32.NewProc("CreateFontW")
	pDeleteObject         = gdi32.NewProc("DeleteObject")
	pShellNotifyIconW     = shell32.NewProc("Shell_NotifyIconW")
)

const (
	wmDestroy       = 0x0002
	wmActivate      = 0x0006
	wmClose         = 0x0010
	wmQuit          = 0x0012
	wmCommand       = 0x0111
	wmKeyDown       = 0x0100
	wmTimer         = 0x0113
	wmHotKey        = 0x0312
	wmApp           = 0x8000
	wmTray          = wmApp + 1
	wmShowRequested = wmApp + 2
	wmSetFont       = 0x0030
	wmSize          = 0x0005

	wsChild       = 0x40000000
	wsVisible     = 0x10000000
	wsBorder      = 0x00800000
	wsVScroll     = 0x00200000
	wsPopup       = 0x80000000
	wsTabStop     = 0x00010000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsExTopmost   = 0x00000008
	wsExToolWin   = 0x00000080
	esAutoHScroll = 0x0080
	esPassword    = 0x0020
	esCenter      = 0x0001
	esMultiline   = 0x0004
	esAutoVScroll = 0x0040
	esReadOnly    = 0x0800
	lbsNotify     = 0x0001
	lbsNoIntegral = 0x0100
	lbsHasStrings = 0x0040
	lbnSelChange  = 0x0001
	lbnDblClk     = 0x0002
	enChange      = 0x0300
	bnClicked     = 0x0000
	lbAddString   = 0x0180
	lbReset       = 0x0184
	lbsetCurSel   = 0x0186
	lbGetCurSel   = 0x0188
	lbGetCount    = 0x018B
	lbSetTopIndex = 0x01B7
	emSetCue      = 0x1502

	swHide      = 0
	swShow      = 5
	swpNoZOrder = 0x0004

	modAlt      = 0x0001
	modControl  = 0x0002
	modShift    = 0x0004
	modNoRepeat = 0x4000
	vkReturn    = 0x0D
	vkEscape    = 0x1B
	vkUp        = 0x26
	vkDown      = 0x28
	vkRight     = 0x27
	vkControl   = 0x11
	vkTab       = 0x09
	hotkeyID    = 1
	timerHideID = 1
	trayID      = 1
	cmdTrayShow = 40001
	cmdTrayQuit = 40002

	nimAdd       = 0x00000000
	nimModify    = 0x00000001
	nimDelete    = 0x00000002
	nifMessage   = 0x00000001
	nifIcon      = 0x00000002
	nifTip       = 0x00000004
	wmRButtonUp  = 0x0205
	wmLButtonDbl = 0x0203
	wmLButtonUp  = 0x0202

	cfUnicodeText = 13
	gmemMoveable  = 0x0002

	smCxScreen  = 0
	smCyScreen  = 1
	colorWindow = 5
	bsDefPush   = 0x0001
	idOK        = 1
	idCancel    = 2
)

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

type point struct{ x, y int32 }

type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

type app struct {
	hwnd       uintptr
	hEdit      uintptr
	hList      uintptr
	hPass      uintptr
	hLabel     uintptr
	hStatus    uintptr
	hDetail    uintptr
	hIcon      uintptr
	font       uintptr
	trayAdded  bool
	vaultPath  string
	entries    []Entry
	matches    []Entry
	mode       string // "search" or "password"
	selected   int
	oldEdit    uintptr
	oldList    uintptr
	oldPass    uintptr
	oldDetail  uintptr
	promptText string
}

var theApp *app

var gwlWndProc uintptr = ^uintptr(3)

var (
	editProcCB = windows.NewCallback(editWndProc)
	listProcCB = windows.NewCallback(listWndProc)
	mainProcCB = windows.NewCallback(mainWndProc)
)

func u16(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return nil
	}
	return p
}

func call(p *windows.LazyProc, args ...uintptr) uintptr {
	r, _, _ := p.Call(args...)
	return r
}

func callErr(p *windows.LazyProc, args ...uintptr) (uintptr, error) {
	r, _, err := p.Call(args...)
	if r == 0 && err != nil && err != windows.ERROR_SUCCESS {
		return r, err
	}
	return r, nil
}

func logf(format string, args ...any) {
	line := fmt.Sprintf("%s %s", time.Now().Format(time.RFC3339), fmt.Sprintf(format, args...))
	fmt.Fprintln(os.Stderr, line)
	base, err := os.UserCacheDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "logf: UserCacheDir error:", err)
		base = os.TempDir()
	}
	dir := filepath.Join(base, "enpass-cli")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "logf: MkdirAll error:", err)
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "enpass-popup.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "logf: OpenFile error:", err)
		return
	}
	defer f.Close()
	fmt.Fprintln(f, line)
}

func ensureAutoStart() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	// Debug builds should not register themselves for Windows startup.
	if strings.Contains(strings.ToLower(filepath.Base(exe)), "debug") {
		logf("autostart skipped for debug build")
		return
	}
	key, _, err := registry.CreateKey(
		registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Run`,
		registry.QUERY_VALUE|registry.SET_VALUE,
	)
	if err != nil {
		logf("autostart registry open failed: %v", err)
		return
	}
	defer key.Close()
	value := `"` + exe + `"`
	if err := key.SetStringValue("EnpassPopup", value); err != nil {
		logf("autostart write failed: %v", err)
		return
	}
	logf("autostart registered: %s", value)
}

func main() {
	runtime.LockOSThread()
	defer func() {
		if r := recover(); r != nil {
			logf("PANIC in main: %v\n%s", r, debug.Stack())
			showMessageBox("Enpass Popup", fmt.Sprintf("Startup error: %v", r))
		}
	}()
	logf("starting: args=%v", os.Args)
	flag.StringVar(&defaultVaultFlag, "vault", "", "path to the Enpass vault folder")
	flag.Parse()

	vaultPath := findVaultPath(defaultVaultFlag)
	logf("vault path: %q", vaultPath)
	if vaultPath == "" {
		showMessageBox("Enpass Popup", "Could not find an Enpass vault. Pass -vault \"<vault folder>\" or set ENPASS_VAULT.")
		return
	}

	// Single instance guard.
	mutexName := u16("Local\\EnpassPopup")
	if h, _, lastErr := pCreateMutexW.Call(0, 1, uintptr(unsafe.Pointer(mutexName))); h == 0 || lastErr == windows.ERROR_ALREADY_EXISTS {
		logf("existing instance detected (h=%d err=%v)", h, lastErr)
		if existing := call(pFindWindowW, uintptr(unsafe.Pointer(u16("EnpassPopupWindow"))), 0); existing != 0 {
			logf("posting show request to existing hwnd=%#x", existing)
			call(pPostMessageW, existing, wmShowRequested, 0, 0)
		} else {
			showMessageBox("Enpass Popup", "Enpass Popup is already running.")
		}
		return
	}

	ensureAutoStart()
	theApp = &app{vaultPath: vaultPath, mode: "search"}
	if err := theApp.createWindow(); err != nil {
		logf("createWindow error: %v", err)
		showMessageBox("Enpass Popup", err.Error())
		return
	}
	logf("window created hwnd=%#x edit=%#x list=%#x pass=%#x", theApp.hwnd, theApp.hEdit, theApp.hList, theApp.hPass)
	if !theApp.registerHotkey() {
		logf("RegisterHotKey failed")
		showMessageBox("Enpass Popup", "Ctrl+Shift+E is already in use by another app.")
		return
	}
	theApp.addTrayIcon()
	logf("tray added=%v", theApp.trayAdded)
	theApp.openPopup()
	logf("openPopup called, mode=%s", theApp.mode)
	theApp.messageLoop()
	logf("message loop exited")
}

var defaultVaultFlag string

func (a *app) messageLoop() {
	var m msg
	for {
		r := call(pGetMessageW, uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		call(pTranslateMessage, uintptr(unsafe.Pointer(&m)))
		call(pDispatchMessageW, uintptr(unsafe.Pointer(&m)))
	}
}

func (a *app) createWindow() error {
	logf("createWindow: step getmodule")
	hInstance := call(pGetModuleHandleW, 0)
	className := u16("EnpassPopupWindow")
	icon := call(pLoadIconW, hInstance, 1)
	if icon == 0 {
		icon = call(pLoadIconW, 0, 32512)
	}
	theApp.hIcon = icon
	cursor := call(pLoadCursorW, 0, 32512)
	brush := call(pGetSysColorBrush, colorWindow)
	logf("createWindow: step registerclass hinst=%#x icon=%#x cursor=%#x brush=%#x", hInstance, icon, cursor, brush)

	wc := wndClassEx{
		cbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		style:         0x0003, // CS_HREDRAW | CS_VREDRAW
		lpfnWndProc:   mainProcCB,
		hInstance:     hInstance,
		hIcon:         icon,
		hCursor:       cursor,
		hbrBackground: brush,
		lpszClassName: className,
	}
	if call(pRegisterClassExW, uintptr(unsafe.Pointer(&wc))) == 0 {
		return errors.New("could not register popup window class")
	}
	logf("createWindow: class registered")

	a.hwnd = call(
		pCreateWindowExW,
		wsExTopmost|wsExToolWin,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(u16("Enpass Popup"))),
		uintptr(wsPopup|wsBorder|wsCaption|wsSysMenu),
		0, 0, 560, 420,
		0, 0, hInstance, 0,
	)
	if a.hwnd == 0 {
		return errors.New("could not create popup window")
	}
	logf("createWindow: window created hwnd=%#x", a.hwnd)

	fontHeight := int32(-15)
	a.font = call(pCreateFontW,
		uintptr(fontHeight), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(u16("Segoe UI"))))

	a.hEdit = a.createChild("EDIT", "", wsChild|wsVisible|wsTabStop|wsBorder|esAutoHScroll, 12, 12, 528, 28, 101)
	a.hList = a.createChild("LISTBOX", "", wsChild|wsVisible|wsTabStop|wsBorder|wsVScroll|lbsNotify|lbsNoIntegral|lbsHasStrings, 12, 48, 528, 320, 102)
	a.hStatus = a.createChild("STATIC", "Type to search · Enter: copy password · Ctrl+Enter: copy username · Ctrl+U: copy URL · Esc: close", wsChild|wsVisible, 12, 378, 528, 20, 103)
	a.hLabel = a.createChild("STATIC", "Enter your Enpass master password once. It is verified and only the derived vault key is stored, protected by Windows DPAPI.", wsChild, 12, 18, 528, 52, 104)
	a.hPass = a.createChild("EDIT", "", wsChild|wsBorder|esPassword|esAutoHScroll, 12, 78, 528, 28, 105)
	a.hDetail = a.createChild("EDIT", "", wsChild|wsBorder|wsVScroll|esMultiline|esAutoVScroll|esReadOnly, 12, 12, 528, 360, 106)
	a.setControlFont(a.hEdit)
	a.setControlFont(a.hList)
	a.setControlFont(a.hStatus)
	a.setControlFont(a.hLabel)
	a.setControlFont(a.hPass)

	logf("createWindow: children edit=%#x list=%#x status=%#x label=%#x pass=%#x", a.hEdit, a.hList, a.hStatus, a.hLabel, a.hPass)
	cue := u16("Search Enpass entries…")
	call(pSendMessageW, a.hEdit, emSetCue, 1, uintptr(unsafe.Pointer(cue)))
	logf("createWindow: cue set, subclassing")

	a.oldEdit = call(pSetWindowLongPtrW, a.hEdit, gwlWndProc, editProcCB)
	a.oldList = call(pSetWindowLongPtrW, a.hList, gwlWndProc, listProcCB)
	a.oldPass = call(pSetWindowLongPtrW, a.hPass, gwlWndProc, editProcCB)
	a.oldDetail = call(pSetWindowLongPtrW, a.hDetail, gwlWndProc, editProcCB)

	a.showWindowMode("search")
	logf("createWindow: initial mode set")
	call(pShowWindow, a.hwnd, swHide)
	return nil
}

func (a *app) setControlFont(h uintptr) {
	if a.font != 0 {
		call(pSendMessageW, h, wmSetFont, a.font, 1)
	}
}

func (a *app) createChild(class, text string, style uint32, x, y, w, h int32, id uintptr) uintptr {
	return call(
		pCreateWindowExW,
		0,
		uintptr(unsafe.Pointer(u16(class))),
		uintptr(unsafe.Pointer(u16(text))),
		uintptr(style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		a.hwnd, id, call(pGetModuleHandleW, 0), 0,
	)
}

func (a *app) showWindowMode(mode string) {
	a.mode = mode
	const width, height = 560, 460
	switch mode {
	case "password":
		call(pShowWindow, a.hEdit, swHide)
		call(pShowWindow, a.hList, swHide)
		call(pShowWindow, a.hStatus, swHide)
		call(pShowWindow, a.hDetail, swHide)
		call(pShowWindow, a.hLabel, swShow)
		call(pShowWindow, a.hPass, swShow)
		call(pSetWindowTextW, a.hLabel, uintptr(unsafe.Pointer(u16("Enter your Enpass master password once. It is verified and only the derived vault key is stored, protected by Windows DPAPI."))))
		a.resizeWindow(0, 0, width, 160)
		call(pSetWindowTextW, a.hwnd, uintptr(unsafe.Pointer(u16("Enpass Popup — Unlock"))))
		call(pSetFocus, a.hPass)
	case "detail":
		call(pShowWindow, a.hEdit, swHide)
		call(pShowWindow, a.hList, swHide)
		call(pShowWindow, a.hLabel, swHide)
		call(pShowWindow, a.hPass, swHide)
		call(pShowWindow, a.hDetail, swShow)
		call(pShowWindow, a.hStatus, swShow)
		call(pMoveWindow, a.hStatus, 12, 420, 528, 24, 1)
		call(pMoveWindow, a.hDetail, 12, 12, 528, 398, 1)
		a.resizeWindow(0, 0, width, 500)
		call(pSetWindowTextW, a.hwnd, uintptr(unsafe.Pointer(u16("Enpass Popup — Details"))))
		call(pSetWindowTextW, a.hStatus, uintptr(unsafe.Pointer(u16("Esc: back · Enter: copy password · Ctrl+Enter: username · Ctrl+U: URL · select text to copy"))))
		call(pSetFocus, a.hDetail)
	default:
		call(pShowWindow, a.hLabel, swHide)
		call(pShowWindow, a.hPass, swHide)
		call(pShowWindow, a.hDetail, swHide)
		call(pShowWindow, a.hEdit, swShow)
		call(pShowWindow, a.hList, swShow)
		call(pShowWindow, a.hStatus, swShow)
		call(pMoveWindow, a.hStatus, 12, 378, 528, 20, 1)
		call(pMoveWindow, a.hDetail, 12, 12, 528, 360, 1)
		a.resizeWindow(0, 0, width, height)
		call(pSetWindowTextW, a.hwnd, uintptr(unsafe.Pointer(u16("Enpass Popup"))))
		call(pSetFocus, a.hEdit)
	}
}

func (a *app) resizeWindow(x, y int32, width, height int32) {
	if x == 0 && y == 0 {
		sw := int32(call(pGetSystemMetrics, smCxScreen))
		x = (sw - width) / 2
		if x < 0 {
			x = 0
		}
		y = 120
	}
	call(pMoveWindow, a.hwnd, uintptr(x), uintptr(y), uintptr(width), uintptr(height), 1)
}

func (a *app) registerHotkey() bool {
	return call(pRegisterHotKey, a.hwnd, hotkeyID, modControl|modShift|modNoRepeat, 'E') != 0
}

func (a *app) addTrayIcon() {
	icon := a.hIcon
	if icon == 0 {
		icon = call(pLoadIconW, 0, 32512)
	}
	var data notifyIconData
	data.cbSize = uint32(unsafe.Sizeof(data))
	data.hWnd = a.hwnd
	data.uID = trayID
	data.uFlags = nifMessage | nifIcon | nifTip
	data.uCallbackMessage = wmTray
	data.hIcon = icon
	copy(data.szTip[:], windows.StringToUTF16("Enpass Popup — Ctrl+Shift+E"))
	if call(pShellNotifyIconW, nimAdd, uintptr(unsafe.Pointer(&data))) != 0 {
		a.trayAdded = true
	}
}

func (a *app) removeTrayIcon() {
	if !a.trayAdded {
		return
	}
	var data notifyIconData
	data.cbSize = uint32(unsafe.Sizeof(data))
	data.hWnd = a.hwnd
	data.uID = trayID
	call(pShellNotifyIconW, nimDelete, uintptr(unsafe.Pointer(&data)))
	a.trayAdded = false
}

func (a *app) showTrayMenu() {
	menu := call(pCreatePopupMenu)
	if menu == 0 {
		return
	}
	call(pAppendMenuW, menu, 0, cmdTrayShow, uintptr(unsafe.Pointer(u16("Open Enpass Popup (Ctrl+Shift+E)"))))
	call(pAppendMenuW, menu, 0, cmdTrayQuit, uintptr(unsafe.Pointer(u16("Quit"))))
	var pt point
	call(pGetCursorPos, uintptr(unsafe.Pointer(&pt)))
	call(pSetForegroundWindow, a.hwnd)
	call(pTrackPopupMenu, menu, 0, uintptr(pt.x), uintptr(pt.y), 0, a.hwnd, 0)
	call(pPostMessageW, a.hwnd, 0, 0, 0)
	call(pDestroyMenu, menu)
}

func (a *app) hidePopup() {
	logf("hidePopup called")
	call(pKillTimer, a.hwnd, timerHideID)
	call(pShowWindow, a.hwnd, swHide)
	a.entries = nil
	a.matches = nil
	a.selected = 0
}

func (a *app) openPopup() {
	logf("openPopup: loading entries from %q", a.vaultPath)
	entries, needPassword, err := loadEntries(a.vaultPath)
	logf("openPopup: load done needPassword=%v err=%v entries=%d", needPassword, err, len(entries))
	if needPassword {
		a.entries = nil
		a.showWindowMode("password")
		call(pSetWindowTextW, a.hPass, 0)
	} else if err != nil {
		a.entries = nil
		a.showWindowMode("search")
		call(pSetWindowTextW, a.hEdit, 0)
		a.populate("")
		call(pSetWindowTextW, a.hStatus, uintptr(unsafe.Pointer(u16("Unlock error: "+err.Error()))))
	} else {
		a.entries = entries
		a.showWindowMode("search")
		call(pSetWindowTextW, a.hEdit, 0)
		a.populate("")
	}
	call(pShowWindow, a.hwnd, swShow)
	call(pSetForegroundWindow, a.hwnd)
	call(pUpdateWindow, a.hwnd)
	if a.mode == "password" {
		call(pSetFocus, a.hPass)
	} else {
		call(pSetFocus, a.hEdit)
	}
	logf("openPopup: shown mode=%s", a.mode)
}

func (a *app) populate(query string) {
	a.matches = filterEntries(a.entries, query)
	call(pSendMessageW, a.hList, lbReset, 0, 0)
	for _, entry := range a.matches {
		label := entry.Title
		if entry.Username != "" {
			label += "  —  " + entry.Username
		}
		call(pSendMessageW, a.hList, lbAddString, 0, uintptr(unsafe.Pointer(u16(label))))
	}
	a.selected = 0
	if len(a.matches) > 0 {
		call(pSendMessageW, a.hList, lbsetCurSel, 0, 0)
		call(pSendMessageW, a.hList, lbSetTopIndex, 0, 0)
	}
	a.updateStatus(len(a.matches))
}

func (a *app) updateStatus(count int) {
	if count == 0 {
		call(pSetWindowTextW, a.hStatus, uintptr(unsafe.Pointer(u16("No matches"))))
		return
	}
	call(pSetWindowTextW, a.hStatus, uintptr(unsafe.Pointer(u16(
		fmt.Sprintf("%d matches · Enter: password · Ctrl+Enter: username · Ctrl+U: URL · →: details · Esc: close", count),
	))))
}

func (a *app) selectedEntry() *Entry {
	if len(a.matches) == 0 {
		return nil
	}
	sel := int(call(pSendMessageW, a.hList, lbGetCurSel, 0, 0))
	if sel < 0 || sel >= len(a.matches) {
		sel = 0
	}
	return &a.matches[sel]
}

func (a *app) openDetails() {
	entry := a.selectedEntry()
	if entry == nil {
		return
	}
	text := detailText(entry)
	call(pSetWindowTextW, a.hDetail, uintptr(unsafe.Pointer(u16(text))))
	a.showWindowMode("detail")
}

func (a *app) backToSearch() {
	a.showWindowMode("search")
	a.updateStatus(len(a.matches))
	call(pSetFocus, a.hEdit)
}

func detailText(entry *Entry) string {
	var b strings.Builder
	b.WriteString(entry.Title)
	b.WriteString("\r\n\r\n")
	for _, field := range entry.Fields {
		label := strings.TrimSpace(field.Label)
		if label == "" {
			label = "Field"
		}
		value := strings.ReplaceAll(field.Value, "\r\n", "\n")
		value = strings.ReplaceAll(value, "\r", "\n")
		value = strings.ReplaceAll(value, "\n", "\r\n    ")
		b.WriteString(label)
		b.WriteString(": ")
		b.WriteString(value)
		b.WriteString("\r\n")
	}
	if note := strings.TrimSpace(entry.Note); note != "" {
		note = strings.ReplaceAll(note, "\r\n", "\n")
		note = strings.ReplaceAll(note, "\r", "\n")
		note = strings.ReplaceAll(note, "\n", "\r\n")
		b.WriteString("\r\nNotes:\r\n")
		b.WriteString(note)
		b.WriteString("\r\n")
	}
	return b.String()
}

func (a *app) moveSelection(delta int) {
	if len(a.matches) == 0 {
		return
	}
	sel := int(call(pSendMessageW, a.hList, lbGetCurSel, 0, 0))
	if sel < 0 {
		sel = 0
	}
	sel += delta
	if sel < 0 {
		sel = 0
	}
	if sel >= len(a.matches) {
		sel = len(a.matches) - 1
	}
	call(pSendMessageW, a.hList, lbsetCurSel, uintptr(sel), 0)
}

func (a *app) copyField(field string) bool {
	entry := a.selectedEntry()
	if entry == nil {
		return false
	}
	var value, label string
	switch field {
	case "username":
		value, label = entry.Username, "username"
	case "url":
		value, label = entry.URL, "URL"
	default:
		value, label = entry.Password, "password"
	}
	if value == "" {
		call(pSetWindowTextW, a.hStatus, uintptr(unsafe.Pointer(u16("No "+label+" for "+entry.Title))))
		return true
	}
	if !copyToClipboard(value) {
		call(pSetWindowTextW, a.hStatus, uintptr(unsafe.Pointer(u16("Could not copy to clipboard"))))
		return true
	}
	call(pSetWindowTextW, a.hStatus, uintptr(unsafe.Pointer(u16("Copied "+label+" — "+entry.Title))))
	call(pKillTimer, a.hwnd, timerHideID)
	call(pSetTimer, a.hwnd, timerHideID, 850, 0)
	return true
}

func (a *app) submitPassword() {
	pw := getWindowText(a.hPass)
	if pw == "" {
		return
	}
	entries, err := unlockWithMasterPassword(a.vaultPath, pw)
	call(pSetWindowTextW, a.hPass, 0)
	if err != nil {
		call(pSetWindowTextW, a.hLabel, uintptr(unsafe.Pointer(u16("Wrong master password or could not open the vault. Try again."))))
		call(pSetFocus, a.hPass)
		return
	}
	a.entries = entries
	a.showWindowMode("search")
	call(pSetWindowTextW, a.hEdit, 0)
	a.populate("")
	call(pSetFocus, a.hEdit)
}

func mainWndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) (result uintptr) {
	defer func() {
		if r := recover(); r != nil {
			logf("PANIC mainWndProc msg=%#x: %v\n%s", message, r, debug.Stack())
			result = 0
		}
	}()
	if theApp == nil {
		return call(pDefWindowProcW, hwnd, uintptr(message), wParam, lParam)
	}
	a := theApp
	switch message {
	case wmHotKey:
		if wParam == hotkeyID {
			a.openPopup()
		}
		return 0
	case wmShowRequested:
		a.openPopup()
		return 0
	case wmCommand:
		controlID := wParam & 0xFFFF
		notification := (wParam >> 16) & 0xFFFF
		switch controlID {
		case 101: // search edit
			if notification == enChange {
				a.populate(getWindowText(a.hEdit))
			}
		case 102: // list
			if notification == lbnDblClk {
				a.copyField("password")
			}
		case cmdTrayShow:
			a.openPopup()
		case cmdTrayQuit:
			call(pDestroyWindow, a.hwnd)
		}
		return 0
	case wmTimer:
		if wParam == timerHideID {
			a.hidePopup()
		}
		return 0
	case wmTray:
		event := lParam & 0xFFFF
		if event == wmRButtonUp {
			a.showTrayMenu()
		} else if event == wmLButtonUp || event == wmLButtonDbl {
			a.openPopup()
		}
		return 0
	case wmClose:
		a.hidePopup()
		return 0
	case wmDestroy:
		a.removeTrayIcon()
		call(pUnregisterHotKey, a.hwnd, hotkeyID)
		call(pPostQuitMessage, 0)
		return 0
	}
	return call(pDefWindowProcW, hwnd, uintptr(message), wParam, lParam)
}

func editWndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) (result uintptr) {
	defer func() {
		if r := recover(); r != nil {
			logf("PANIC editWndProc msg=%#x: %v\n%s", message, r, debug.Stack())
			result = 0
		}
	}()
	a := theApp
	if a != nil && message == wmKeyDown {
		if hwnd == a.hPass {
			switch wParam {
			case vkReturn:
				a.submitPassword()
				return 0
			case vkEscape:
				a.hidePopup()
				return 0
			}
		} else if hwnd == a.hDetail {
			ctrl := call(pGetKeyState, vkControl)&0x8000 != 0
			switch wParam {
			case vkEscape:
				a.backToSearch()
				return 0
			case vkReturn:
				if ctrl {
					a.copyField("username")
				} else {
					a.copyField("password")
				}
				return 0
			case 'U':
				if ctrl {
					a.copyField("url")
					return 0
				}
			}
		} else if hwnd == a.hEdit {
			ctrl := call(pGetKeyState, vkControl)&0x8000 != 0
			switch wParam {
			case vkReturn:
				if ctrl {
					a.copyField("username")
				} else {
					a.copyField("password")
				}
				return 0
			case vkEscape:
				a.hidePopup()
				return 0
			case vkUp:
				a.moveSelection(-1)
				return 0
			case vkDown:
				a.moveSelection(1)
				return 0
			case vkRight:
				a.openDetails()
				return 0
			case 'U':
				if ctrl {
					a.copyField("url")
					return 0
				}
			case vkTab:
				call(pSetFocus, a.hList)
				return 0
			}
		}
	}
	old := a.oldEdit
	if hwnd == a.hList {
		old = a.oldList
	} else if hwnd == a.hPass {
		old = a.oldPass
	} else if hwnd == a.hDetail {
		old = a.oldDetail
	}
	if old != 0 {
		return call(pCallWindowProcW, old, hwnd, uintptr(message), wParam, lParam)
	}
	return call(pDefWindowProcW, hwnd, uintptr(message), wParam, lParam)
}

func listWndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) (result uintptr) {
	defer func() {
		if r := recover(); r != nil {
			logf("PANIC listWndProc msg=%#x: %v\n%s", message, r, debug.Stack())
			result = 0
		}
	}()
	a := theApp
	if a != nil && message == wmKeyDown {
		ctrl := call(pGetKeyState, vkControl)&0x8000 != 0
		switch wParam {
		case vkReturn:
			if ctrl {
				a.copyField("username")
			} else {
				a.copyField("password")
			}
			return 0
		case vkEscape:
			a.hidePopup()
			return 0
		case vkRight:
			a.openDetails()
			return 0
		case 'U':
			if ctrl {
				a.copyField("url")
				return 0
			}
		case vkTab:
			call(pSetFocus, a.hEdit)
			return 0
		}
	}
	if a != nil && a.oldList != 0 {
		return call(pCallWindowProcW, a.oldList, hwnd, uintptr(message), wParam, lParam)
	}
	return call(pDefWindowProcW, hwnd, uintptr(message), wParam, lParam)
}

func getWindowText(hwnd uintptr) string {
	length := int(call(pGetWindowTextLengthW, hwnd))
	if length <= 0 {
		return ""
	}
	buf := make([]uint16, length+1)
	call(pGetWindowTextW, hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf)
}

func copyToClipboard(text string) bool {
	utf16 := windows.StringToUTF16(text)
	bytes := len(utf16) * 2
	if call(pOpenClipboard, theApp.hwnd) == 0 {
		return false
	}
	defer call(pCloseClipboard)
	call(pEmptyClipboard)
	h := call(pGlobalAlloc, gmemMoveable, uintptr(bytes))
	if h == 0 {
		return false
	}
	ptr := call(pGlobalLock, h)
	if ptr == 0 {
		return false
	}
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(utf16))
	copy(dst, utf16)
	call(pGlobalUnlock, h)
	return call(pSetClipboardData, cfUnicodeText, h) != 0
}

func showMessageBox(title, text string) {
	call(pMessageBoxW, 0, uintptr(unsafe.Pointer(u16(text))), uintptr(unsafe.Pointer(u16(title))), 0x40)
}

// ---- Vault loading ----

func findVaultPath(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	if env := strings.TrimSpace(os.Getenv("ENPASS_VAULT")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	roots := []string{
		filepath.Join(home, "Documents", "Enpass", "Vaults"),
		filepath.Join(home, "Documents", "Enpass"),
	}
	if appdata := os.Getenv("APPDATA"); appdata != "" {
		roots = append(roots,
			filepath.Join(appdata, "Sinew Software Systems Pvt Ltd", "Enpass"),
			filepath.Join(appdata, "Sinew Software Systems Pvt Ltd", "Enpass", "Enpass"),
		)
	}
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		roots = append(roots,
			filepath.Join(local, "Packages", "SinewSoftwareSystems.EnpassPasswordManager_fwdy0m65qb6h2", "LocalState", "Vaults"),
		)
	}
	skip := map[string]bool{"Backups": true, "Crashes": true, "fav": true, "icons": true, "temp": true, "_MACOSX": true}
	type found struct {
		path string
		mod  int64
	}
	var vaults []found
	seen := map[string]bool{}
	for _, root := range roots {
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if path != root && (skip[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
					return filepath.SkipDir
				}
				rel, _ := filepath.Rel(root, path)
				if strings.Count(rel, string(os.PathSeparator)) > 4 {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Name() == "vault.enpassdb" && !seen[path] {
				seen[path] = true
				if info, err := d.Info(); err == nil {
					vaults = append(vaults, found{path: filepath.Dir(path), mod: info.ModTime().UnixNano()})
				}
			}
			return nil
		})
	}
	if len(vaults) == 0 {
		return ""
	}
	sort.Slice(vaults, func(i, j int) bool { return vaults[i].mod > vaults[j].mod })
	return vaults[0].path
}

func fieldTypeLabel(fieldType string) string {
	switch fieldType {
	case "username":
		return "Username"
	case "email":
		return "Email"
	case "password":
		return "Password"
	case "url":
		return "URL"
	case "totp":
		return "TOTP"
	case "phone":
		return "Phone"
	case "numeric":
		return "Number"
	case "date":
		return "Date"
	case "text":
		return "Text"
	case "pin":
		return "PIN"
	case "ccName":
		return "Cardholder"
	case "ccType":
		return "Card Type"
	case "ccNumber":
		return "Card Number"
	case "ccCvc":
		return "CVC"
	case "ccPin":
		return "PIN"
	case "ccExpiry":
		return "Expiry Date"
	case "ccBankname":
		return "Bank"
	case "ccTxnpassword":
		return "Transaction Password"
	case "ccValidfrom":
		return "Valid From"
	default:
		return "Field"
	}
}

func isMonospacedField(fieldType string) bool {
	switch fieldType {
	case "password", "totp", "pin", "ccNumber", "ccCvc", "ccPin", "ccExpiry", "ccTxnpassword":
		return true
	default:
		return false
	}
}

func extractEntries(vault *enpass.Vault) ([]Entry, error) {
	cards, err := vault.GetAllFields("", nil)
	if err != nil {
		return nil, err
	}
	byUUID := map[string]*Entry{}
	order := []string{}
	for _, card := range cards {
		if card.Deleted != 0 {
			continue
		}
		entry, ok := byUUID[card.UUID]
		if !ok {
			entry = &Entry{
				UUID:     card.UUID,
				Title:    strings.TrimSpace(card.Title),
				Username: strings.TrimSpace(card.Subtitle),
				Note:     strings.TrimSpace(card.Note),
				Category: card.Category,
			}
			byUUID[card.UUID] = entry
			order = append(order, card.UUID)
		}
		if card.Type == "section" {
			continue
		}
		value, derr := card.Decrypt()
		if derr != nil || strings.TrimSpace(value) == "" {
			continue
		}
		label := strings.TrimSpace(card.Label)
		if label == "" {
			label = fieldTypeLabel(card.Type)
		}
		entry.Fields = append(entry.Fields, EntryField{
			Label:      label,
			Value:      value,
			Monospaced: isMonospacedField(card.Type),
		})
		switch card.Type {
		case "username":
			if strings.TrimSpace(value) != "" {
				entry.Username = strings.TrimSpace(value)
			}
		case "email":
			if entry.Username == "" && strings.TrimSpace(value) != "" {
				entry.Username = strings.TrimSpace(value)
			}
		case "url":
			if entry.URL == "" && strings.TrimSpace(value) != "" {
				entry.URL = strings.TrimSpace(value)
			}
		case "password":
			if entry.Password == "" && value != "" {
				entry.Password = value
			}
		}
	}
	entries := make([]Entry, 0, len(order))
	for _, id := range order {
		if entry := byUUID[id]; entry != nil && entry.Title != "" {
			entries = append(entries, *entry)
		}
	}
	return entries, nil
}

func resolveVault(vaultPath string) string {
	resolved, err := filepath.EvalSymlinks(vaultPath)
	if err == nil && resolved != "" {
		return resolved
	}
	return vaultPath
}

func loadEntries(vaultPath string) ([]Entry, bool, error) {
	store, err := unlock.NewBiometricStore(resolveVault(vaultPath), logrus.ErrorLevel)
	if err != nil {
		return nil, false, err
	}
	key, err := store.Read()
	if err != nil {
		return nil, false, err
	}
	if len(key) == 0 {
		return nil, true, nil
	}
	vault, err := enpass.NewVault(vaultPath, logrus.ErrorLevel)
	if err != nil {
		return nil, false, err
	}
	defer vault.Close()
	if err := vault.Open(&enpass.VaultCredentials{DBKey: key}); err != nil {
		// The stored key may be stale after a master-password change.
		return nil, true, nil
	}
	entries, err := extractEntries(vault)
	return entries, false, err
}

func unlockWithMasterPassword(vaultPath, password string) ([]Entry, error) {
	vault, err := enpass.NewVault(vaultPath, logrus.ErrorLevel)
	if err != nil {
		return nil, err
	}
	defer vault.Close()
	credentials := &enpass.VaultCredentials{Password: password}
	if err := vault.Open(credentials); err != nil {
		return nil, err
	}
	entries, err := extractEntries(vault)
	if err != nil {
		return nil, err
	}
	store, err := unlock.NewBiometricStore(resolveVault(vaultPath), logrus.ErrorLevel)
	if err == nil {
		_ = store.Write(credentials.DBKey)
	}
	return entries, nil
}
