package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

// The inspect cases run detect over synthetic bundles the way detect's own
// tests build them (makeBundle: Contents/MacOS/main, Resources, Frameworks and
// an Info.plist naming "main"), served from a fixture tree (tree.json over
// root/). Every tool detect runs is scripted and recorded in calls.json:
// plutil, otool, file, codesign, spctl, ps and sqlite3.

const (
	contractInspectHome = "/Users/user"
	contractInspectTCC  = "SELECT hex(client), hex(service) FROM access WHERE auth_value >= 2 AND typeof(client) = 'text';"
	contractInspectPS   = "pid=,rss=,lstart=,comm="
	contractInspectELF  = "\x7fELF placeholder"
)

// ctDetectFS is a ctTree as detect's filesystem: ctFS plus streaming opens of
// the files whose content the tree holds.
type ctDetectFS struct{ ctFS }

type ctFile struct{ *bytes.Reader }

func (ctFile) Close() error { return nil }

func (f ctDetectFS) Open(p string) (detect.File, error) {
	b, err := f.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return ctFile{bytes.NewReader(b)}, nil
}

var _ io.ReaderAt = ctFile{}

// ctApp is one synthetic bundle under /Applications.
type ctApp struct {
	name  string
	info  map[string]any    // Info.plist keys besides CFBundleExecutable
	noExe bool              // no CFBundleExecutable
	exe   string            // main executable content
	files map[string]string // bundle-relative files with content
	sized map[string]int64  // bundle-relative files known by size only
	dirs  []string          // bundle-relative directories
	otool map[string]string // bundle-relative binary -> linked libraries, one per line
	arch  string            // `file` output after "<exe>: "
	sign  string            // codesign -dv stderr; "" is unsigned
	ents  string            // codesign entitlements XML; "" fails
	// verify is the `codesign --verify` answer; nil is not scripted.
	verify *proc.Result
	spctl  *proc.Result
	plists map[string]map[string]any // bundle-relative plist -> plutil json
	xml    string                    // plutil xml1 of Info.plist
}

func (a ctApp) path() string { return "/Applications/" + a.name + ".app" }

const (
	ctCDHash     = "0123456789abcdef0123456789abcdef01234567"
	ctTeam       = "ABCDE12345"
	ctSignFlags  = "CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=28+7 location=embedded\n"
	ctSignHeader = "Executable=%s/Contents/MacOS/main\nIdentifier=%s\nFormat=app bundle with Mach-O universal (x86_64 arm64)\n"
)

func ctSigned(app, id string, flags string, authorities []string, stapled bool) string {
	var b strings.Builder
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(ctSignHeader, "%s/", app+"/"), "Identifier=%s", "Identifier="+id))
	b.WriteString(flags)
	b.WriteString("Hash type=sha256 size=32\nCDHash=" + ctCDHash + "\nSignature size=9000\n")
	for _, a := range authorities {
		b.WriteString("Authority=" + a + "\n")
	}
	if stapled {
		b.WriteString("Notarization Ticket=stapled\n")
	}
	b.WriteString("TeamIdentifier=" + ctTeam + "\nSealed Resources version=2 rules=13 files=120\nInternal requirements count=1 size=200\n")
	return b.String()
}

func ctDevID(app, id string, stapled bool) string {
	return ctSigned(app, id, ctSignFlags, []string{"Developer ID Application: Example Corp (" + ctTeam + ")", "Developer ID Certification Authority", "Apple Root CA"}, stapled)
}

func ctEntitlements(keys ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>`)
	for _, k := range keys {
		if strings.HasPrefix(k, "<") {
			b.WriteString(k)
			continue
		}
		b.WriteString("<key>" + k + "</key><true/>")
	}
	b.WriteString("</dict></plist>")
	return b.String()
}

func ctOtool(path, libs string) string {
	var b strings.Builder
	b.WriteString(path + ":\n")
	for _, l := range strings.Split(strings.TrimSpace(libs), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			b.WriteString("\t" + l + " (compatibility version 1.0.0, current version 1.0.0)\n")
		}
	}
	return b.String()
}

func ctRust(n int) string { return strings.Repeat("core::panicking::panic_fmt\n", n) }

// contractInspectApps are the bundles: one per framework layer detect
// classifies, plus the metadata, signing and sub-detection shapes.
func contractInspectApps() []ctApp {
	devIDVerified := &proc.Result{}
	return []ctApp{
		{
			name: "Chatter",
			info: map[string]any{
				"CFBundleIdentifier": "com.chatter.desktop", "CFBundleShortVersionString": "4.41.0", "CFBundleVersion": "441000",
				"NSMicrophoneUsageDescription": "Chatter uses the microphone for calls.", "NSCameraUsageDescription": "Chatter uses the camera for video <calls> & more.",
				"LSMinimumSystemVersion": "11.0", "NSHighResolutionCapable": true,
			},
			exe: "launcher https://updates.chatter.example/check?x=1 https://www.w3.org/2000/svg",
			files: map[string]string{
				"Contents/Resources/app.asar": strings.Repeat("x", 300) + "https://API.Chatter.example/v1 http://cdn.chatter-static.example/a.js https://json-schema.org/draft",
				"Contents/Resources/app.asar.unpacked/node_modules/node-pty/package.json":                                        `{"name":"node-pty","version":"1.0.0"}`,
				"Contents/Resources/app.asar.unpacked/node_modules/node-pty/build/Release/pty.node":                              "native addon",
				"Contents/Resources/app.asar.unpacked/node_modules/keytar/package.json":                                          `{"name":"keytar","version":"7.9.0"}`,
				"Contents/Resources/app.asar.unpacked/node_modules/keytar/build/Release/keytar.node":                             "native addon",
				"Contents/Resources/app.asar.unpacked/node_modules/keytar/build/Release/libKeytarSwift.dylib":                    "sidecar",
				"Contents/Resources/app.asar.unpacked/node_modules/keytar/keytar.node.dSYM/Contents/Resources/DWARF/keytar.node": "debug",
				"Contents/Resources/app.asar.unpacked/node_modules/rustmod/package.json":                                         `{"name":"rustmod"}`,
				"Contents/Resources/app.asar.unpacked/node_modules/rustmod/index.node":                                           "rust addon",
				"Contents/Resources/app.asar.unpacked/node_modules/rustmod/librustmod_core.dylib":                                ctRust(60),
				"Contents/Resources/app.asar.unpacked/node_modules/@scope/pkg/index.js":                                          "module.exports = 1",
				"Contents/Resources/app/node_modules/plain/plain.node":                                                           "plain",
			},
			dirs: []string{
				"Contents/Frameworks/Electron Framework.framework", "Contents/Frameworks/Squirrel.framework", "Contents/Frameworks/Mantle.framework",
				"Contents/Frameworks/Chatter Helper.app", "Contents/Frameworks/Chatter Helper (GPU).app", "Contents/Frameworks/Chatter Helper (Renderer).app",
			},
			plists: map[string]map[string]any{
				"Contents/Frameworks/Electron Framework.framework/Resources/Info.plist": {"CFBundleVersion": "31.2.0"},
			},
			otool: map[string]string{
				"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n@rpath/Electron Framework.framework/Electron Framework",
				"Contents/Resources/app.asar.unpacked/node_modules/node-pty/build/Release/pty.node":  "/usr/lib/libc++.1.dylib\n/usr/lib/libSystem.B.dylib",
				"Contents/Resources/app.asar.unpacked/node_modules/keytar/build/Release/keytar.node": "@rpath/libKeytarSwift.dylib\n@rpath/libMissing.dylib\n/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/Combine.framework/Versions/A/Combine",
				"Contents/Resources/app.asar.unpacked/node_modules/rustmod/index.node":               "@rpath/librustmod_core.dylib\n/usr/lib/libSystem.B.dylib",
			},
			arch:   "Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64]",
			sign:   ctDevID("/Applications/Chatter.app", "com.chatter.desktop", true),
			ents:   ctEntitlements("com.apple.security.cs.allow-jit", "com.apple.security.network.client", "com.apple.security.device.audio-input", "com.apple.security.cs.disable-library-validation", "com.apple.security.files.user-selected.read-write"),
			verify: devIDVerified,
			spctl:  &proc.Result{ExitCode: 0, Stderr: []byte("/Applications/Chatter.app: accepted\nsource=Notarized Developer ID\norigin=Developer ID Application: Example Corp (" + ctTeam + ")\n")},
		},
		{
			name: "Notes Pro",
			info: map[string]any{
				"CFBundleIdentifier": "com.notespro.mac", "CFBundleShortVersionString": "2.0", "CFBundleVersion": "2.0",
				"SUFeedURL": "https://notespro.example/appcast.xml?a=1&b=2", "NSAppleEventsUsageDescription": "Automate Notes.",
				"NSLocationUsageDescription": 7,
			},
			exe:  "swift app",
			dirs: []string{"Contents/Frameworks/Sparkle.framework", "Contents/XPCServices/Renderer.xpc", "Contents/XPCServices/Indexer.xpc", "Contents/PlugIns/Share.appex", "Contents/PlugIns/Widget.appex"},
			otool: map[string]string{"Contents/MacOS/main": `/System/Library/Frameworks/SwiftUI.framework/Versions/A/SwiftUI
/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit
/System/Library/Frameworks/AppIntents.framework/Versions/A/AppIntents
/System/Library/Frameworks/ScreenCaptureKit.framework/Versions/A/ScreenCaptureKit
/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight
/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation
@rpath/Sparkle.framework/Versions/B/Sparkle
/usr/lib/swift/libswiftCore.dylib
/usr/lib/swift/libswiftFoundation.dylib
/usr/lib/swift/libswiftCore.dylib
/usr/lib/libSystem.B.dylib`},
			arch: "Mach-O 64-bit executable arm64",
			sign: ctDevID("/Applications/Notes Pro.app", "com.notespro.mac", false),
			ents: ctEntitlements("com.apple.security.app-sandbox", "com.apple.security.network.client", "<key>com.apple.security.device.camera</key><false/>",
				"<key>com.apple.security.application-groups</key>\n<array>\n\t<string>group.com.notespro.shared</string>\n\t<string> ABCDE12345.com.notespro </string>\n\t<string>group.com.notespro.shared</string>\n</array>"),
		},
		{
			name: "Ledger",
			info: map[string]any{"CFBundleIdentifier": "com.ledger.books", "CFBundleShortVersionString": "5.1", "CFBundleVersion": "510"},
			dirs: []string{"Contents/_MASReceipt"},
			files: map[string]string{
				"Contents/_MASReceipt/receipt": "receipt",
			},
			otool:  map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/Cocoa.framework/Versions/A/Cocoa\n/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation\n/usr/lib/libobjc.A.dylib"},
			arch:   "Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64]",
			sign:   ctSigned("/Applications/Ledger.app", "com.ledger.books", "CodeDirectory v=20400 size=1234 flags=0x0(none) hashes=28+7 location=embedded\n", []string{"Apple Mac OS Application Signing", "Apple Worldwide Developer Relations Certification Authority", "Apple Root CA"}, false),
			ents:   ctEntitlements("com.apple.security.app-sandbox", "com.apple.security.automation.apple-events", "<key>com.apple.security.temporary-exception.apple-events</key><array><string>com.apple.mail</string></array>"),
			verify: &proc.Result{ExitCode: 1, Stderr: []byte("/Applications/Ledger.app: resource fork, Finder information, or similar detritus not allowed\nIn subcomponent: /Applications/Ledger.app/Contents/Frameworks/X.framework\n")},
			xml: `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDocumentTypes</key>
	<array>
		<dict>
			<key>CFBundleTypeExtensions</key>
			<array>
				<string>ledger</string>
				<string>ldg</string>
				<string>ledger</string>
			</array>
			<key>CFBundleTypeName</key>
			<string>Ledger Book</string>
			<key>CFBundleTypeRole</key>
			<string>Editor</string>
		</dict>
		<dict>
			<key>CFBundleTypeName</key>
			<string> CSV &amp; Text </string>
			<key>CFBundleTypeRole</key>
			<string>Viewer</string>
		</dict>
		<dict>
			<key>LSItemContentTypes</key>
			<array>
				<string>public.data</string>
			</array>
		</dict>
	</array>
	<key>CFBundleExecutable</key>
	<string>main</string>
	<key>CFBundleURLTypes</key>
	<array>
		<dict>
			<key>CFBundleURLName</key>
			<string>Ledger</string>
			<key>CFBundleURLSchemes</key>
			<array>
				<string>ledger</string>
				<string>ledger-sync</string>
			</array>
		</dict>
	</array>
	<key>NSMainNibFile</key>
	<string>MainMenu</string>
	<key>NSPrincipalClass</key>
	<string>NSApplication</string>
	<key>NSServices</key>
	<array>
		<dict>
			<key>NSMenuItem</key>
			<dict>
				<key>default</key>
				<string>Import to Ledger</string>
			</dict>
			<key>NSMessage</key>
			<string>importText</string>
			<key>NSPortName</key>
			<string>Ledger</string>
		</dict>
		<dict>
			<key>NSMessage</key>
			<string>quickEntry</string>
		</dict>
	</array>
</dict>
</plist>
`,
		},
		{
			name:  "WebShell",
			files: map[string]string{"Contents/Resources/web/index.html": "<html></html>"},
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit"},
			arch:  "Mach-O 64-bit executable x86_64",
			sign:  "Executable=/Applications/WebShell.app/Contents/MacOS/main\nIdentifier=main\nCodeDirectory v=20400 size=500 flags=0x2(adhoc) hashes=10+2 location=embedded\nCDHash=" + ctCDHash + "\nSignature=adhoc\nTeamIdentifier=not set\n",
		},
		{
			name: "Pixelate",
			info: map[string]any{"CFBundleIdentifier": "io.pixelate.app", "CFBundleShortVersionString": "1.6.0", "CFBundleVersion": "1.6.0"},
			exe:  ctRust(120) + "RUST_BACKTRACE",
			files: map[string]string{
				"Contents/Resources/tauri.conf.json": `{"package":{"productName":"Pixelate","version":"1.6.0"}}`,
			},
			otool:  map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit\n/System/Library/Frameworks/Metal.framework/Versions/A/Metal\n/System/Library/Frameworks/Security.framework/Versions/A/Security\n/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"},
			arch:   "Mach-O 64-bit executable arm64",
			sign:   ctDevID("/Applications/Pixelate.app", "io.pixelate.app", true),
			verify: &proc.Result{ExitCode: 1, Stderr: []byte("/Applications/Pixelate.app: a sealed resource is missing or invalid\nfile modified: /Applications/Pixelate.app/Contents/Resources/icon.icns\n")},
			spctl:  &proc.Result{ExitCode: 3, Stderr: []byte("/Applications/Pixelate.app: rejected\nsource=Notarized Developer ID\n")},
		},
		{
			name:   "Raycastish",
			info:   map[string]any{"CFBundleIdentifier": "com.raycastish.app"},
			exe:    ctRust(150),
			files:  map[string]string{"Contents/Resources/tauri.conf.json5": `{"version":"2.2.0"}`},
			arch:   "Mach-O 64-bit executable arm64",
			sign:   ctSigned("/Applications/Raycastish.app", "com.raycastish.app", ctSignFlags, []string{"Software Signing", "Apple Code Signing Certification Authority", "Apple Root CA"}, false),
			verify: &proc.Result{ExitCode: 1, Stderr: []byte("/Applications/Raycastish.app: code has no resources but signature indicates they must be present\n")},
			spctl:  &proc.Result{ExitCode: 1, Stderr: []byte("/Applications/Raycastish.app: a sealed resource is missing or invalid\n")},
		},
		{
			name:  "Wailsy",
			exe:   "\xff Go buildinf:\x08\x02 github.com/wailsapp/wails/v2/pkg/application",
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit"},
			arch:  "Mach-O 64-bit executable x86_64",
			sign:  "/Applications/Wailsy.app: code object is not signed at all\n",
		},
		{
			name:  "Ollamaish",
			exe:   "\xff Go buildinf:\x08\x02 github.com/ollamaish/app",
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit"},
			arch:  "Mach-O 64-bit executable arm64",
		},
		{
			name: "GoTool",
			exe:  "\xff Go buildinf: plain go",
			arch: "Mach-O 64-bit executable arm64",
		},
		{
			name: "Composer",
			info: map[string]any{"CFBundleIdentifier": "org.example.composer"},
			files: map[string]string{
				"Contents/runtime/Contents/Home/lib/server/libjvm.dylib": "jvm",
				"Contents/app/libskiko-macos-arm64.dylib":                "skiko",
				"Contents/app/composer.jar":                              "jar",
				"Contents/app/kotlin-stdlib.jar":                         "jar",
			},
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/Cocoa.framework/Versions/A/Cocoa"},
		},
		{
			name: "Analyzer",
			files: map[string]string{
				"Contents/Eclipse/plugins/liba.jar": "", "Contents/Eclipse/plugins/libb.jar": "", "Contents/Eclipse/plugins/libc.jar": "",
				"Contents/Eclipse/plugins/libd.jar": "", "Contents/Eclipse/plugins/libe.jar": "", "Contents/Eclipse/plugins/libf.jar": "",
				"Contents/Eclipse/plugins/org.eclipse.osgi_3.18.jar": "",
			},
		},
		{
			name:  "Installer4",
			dirs:  []string{"Contents/jre"},
			files: map[string]string{"Contents/Resources/app/.install4j/i4jruntime.jar": ""},
		},
		{
			name:  "NetBeansy",
			dirs:  []string{"Contents/PlugIns/jdk"},
			files: map[string]string{"Contents/Resources/netbeans/lib/org-netbeans-core.jar": ""},
		},
		{
			name:  "SwingApp",
			sized: map[string]int64{"Contents/Java/lib/server/libjvm.dylib": 18_000_000, "Contents/Java/lib/zz/server/libjvm.dylib": 18_000_000},
			files: map[string]string{"Contents/Java/app.jar": "jar"},
		},
		{
			name:   "Fluttery",
			info:   map[string]any{"CFBundleIdentifier": "com.fluttery.app"},
			dirs:   []string{"Contents/Frameworks/FlutterMacOS.framework"},
			plists: map[string]map[string]any{"Contents/Frameworks/FlutterMacOS.framework/Resources/Info.plist": {"CFBundleVersion": "1.0", "CFBundleShortVersionString": "3.22.0"}},
		},
		{
			name: "Qtty",
			info: map[string]any{"CFBundleIdentifier": "org.qtty.viewer", "CFBundleShortVersionString": "0.9"},
			exe:  "#!/bin/sh\nexport PYTHONPATH=\"$RES/lib\"\nexec \"/opt/homebrew/bin/python3.12\" main.py\n",
			dirs: []string{"Contents/Frameworks/QtCore.framework", "Contents/Frameworks/Python.framework", "Contents/Resources/lib/python"},
			files: map[string]string{
				"Contents/Resources/__boot__.py":                                                                "import sys",
				"Contents/Resources/site.py":                                                                    "",
				"Contents/Frameworks/Python.framework/Resources/Info.plist":                                     "CFBundleShortVersionString = 3.11.9\n",
				"Contents/Resources/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA":            "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n",
				"Contents/Resources/lib/python3.11/site-packages/PyQt6-6.7.0.dist-info/METADATA":                "Name: PyQt6\nVersion: 6.7.0\n",
				"Contents/Resources/lib/python3.11/site-packages/attrs-23.1.0.egg-info/PKG-INFO":                "Name: attrs\nVersion: 23.1.0\n",
				"Contents/Resources/lib/python3.11/site-packages/notes/METADATA":                                "Name: ignored\n",
				"Contents/Resources/lib/python3.11/lib-dynload/_ssl.cpython-311-darwin.so":                      "ssl ext",
				"Contents/Resources/lib/python3.11/site-packages/keyring/keychain_bridge.cpython-311-darwin.so": "kc ext",
				"Contents/Resources/lib/python3.11/site-packages/plain/_speedups.so":                            "x",
			},
			plists: map[string]map[string]any{"Contents/Frameworks/QtCore.framework/Resources/Info.plist": {"CFBundleVersion": "6.7.2"}},
			otool: map[string]string{
				"Contents/Resources/lib/python3.11/lib-dynload/_ssl.cpython-311-darwin.so":                      "/System/Library/Frameworks/Security.framework/Versions/A/Security\n/usr/lib/libc++.1.dylib\n@rpath/libpython3.11.dylib",
				"Contents/Resources/lib/python3.11/site-packages/keyring/keychain_bridge.cpython-311-darwin.so": "/System/Library/Frameworks/CoreLocation.framework/Versions/A/CoreLocation\n/System/Library/Frameworks/ScreenCaptureKit.framework/Versions/A/ScreenCaptureKit\n/usr/lib/swift/libswiftCore.dylib",
			},
		},
		{
			name: "Reactor",
			dirs: []string{"Contents/Frameworks/hermes.framework"},
		},
		{
			name:  "Catalyst",
			info:  map[string]any{"CFBundleIdentifier": "com.catalyst.ipad"},
			otool: map[string]string{"Contents/MacOS/main": "/System/iOSSupport/System/Library/Frameworks/UIKit.framework/Versions/A/UIKit\n/System/iOSSupport/System/Library/Frameworks/SwiftUI.framework/Versions/A/SwiftUI\n/usr/lib/swift/libswiftUIKit.dylib"},
		},
		{
			name:  "CatalystObjC",
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/PrivateFrameworks/UIKitMacHelper.framework/Versions/A/UIKitMacHelper"},
		},
		{
			name:  "Swifty",
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/usr/lib/swift/libswiftAppKit.dylib\n/usr/lib/swift/libswiftCore.dylib"},
		},
		{
			name: "Browsr",
			info: map[string]any{"CFBundleIdentifier": "com.browsr.app"},
			dirs: []string{"Contents/Frameworks/Sparkle.framework"},
			files: map[string]string{
				"Contents/Frameworks/Browsr Framework.framework/Versions/Current/Browsr Framework": "real browser",
				"Contents/Frameworks/Other.framework/Other":                                        "x",
			},
			otool: map[string]string{"Contents/Frameworks/Browsr Framework.framework/Versions/Current/Browsr Framework": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/Metal.framework/Versions/A/Metal"},
		},
		{name: "Mystery", exe: "\x00\x01"},
		{name: "NoExec", noExe: true, dirs: []string{"Contents/Frameworks/React.framework"}},
		{name: "Ghost", info: map[string]any{"CFBundleExecutable": "gone"}},
	}
}

// contractInspectHost is the system state every case shares: the user's
// LaunchAgents and the system's LaunchDaemons, both TCC databases, user data
// under ~/Library and the process table.
func contractInspectHost(t *ctTree, fake *proc.Fake) {
	agents := map[string]string{
		contractInspectHome + "/Library/LaunchAgents/com.chatter.desktop.ShipIt.plist": `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>com.chatter.desktop.ShipIt</string><key>RunAtLoad</key>
	<true/><key>KeepAlive</key><false/></dict></plist>`,
		contractInspectHome + "/Library/LaunchAgents/org.other.agent.plist": `<plist><dict><key>ProgramArguments</key><array><string>/usr/local/bin/other</string></array></dict></plist>`,
		"/Library/LaunchDaemons/org.helper.notes.plist":                     `<plist><dict><key>ProgramArguments</key><array><string>/Applications/Notes Pro.app/Contents/MacOS/helper</string></array><key>KeepAlive</key><true/><key>RunAtLoad</key><false/></dict></plist>`,
		"/Library/LaunchAgents/com.chatter.updater.plist":                   `<plist><dict><key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>`,
	}
	for _, p := range ctSorted(agents) {
		xml := agents[p]
		t.text(p, "bplist00")
		fake.OnExact("plutil", []string{"-convert", "xml1", "-o", "-", p}, proc.Response{Result: proc.Result{Stdout: []byte(xml)}})
	}
	t.text(contractInspectHome+"/Library/LaunchAgents/notes.txt", "not a plist")
	userTCC := contractInspectHome + "/Library/Application Support/com.apple.TCC/TCC.db"
	sysTCC := "/Library/Application Support/com.apple.TCC/TCC.db"
	t.file(userTCC, 65536)
	t.file(sysTCC, 65536)
	row := func(client, service string) string {
		return strings.ToUpper(hex.EncodeToString([]byte(client))) + "|" + strings.ToUpper(hex.EncodeToString([]byte(service)))
	}
	rows := []string{
		row("com.chatter.desktop", "kTCCServiceMicrophone"), row("com.chatter.desktop", "kTCCServiceScreenCapture"),
		row("com.chatter.desktop", "kTCCServiceMicrophone"), row("com.notespro.mac", "kTCCServiceAppleEvents"),
		row("com.other", "kTCCServiceCamera"), "garbage",
	}
	fake.OnExact("sqlite3", []string{userTCC, contractInspectTCC}, proc.Response{Result: proc.Result{Stdout: []byte(strings.Join(rows, "\n") + "\n")}})
	fake.OnExact("sqlite3", []string{sysTCC, contractInspectTCC}, proc.Response{Result: proc.Result{ExitCode: 1, Stderr: []byte("Error: unable to open database \"" + sysTCC + "\": authorization denied\n")}})

	lib := contractInspectHome + "/Library/"
	t.sparse(lib+"Application Support/Chatter/IndexedDB/data.ldb", 900_000, 1760)
	t.file(lib+"Application Support/Chatter/Preferences", 2_000)
	t.file(lib+"Caches/com.chatter.desktop/Cache_Data/f_000001", 3_500_000)
	t.file(lib+"Logs/Chatter/main.log", 40_000)
	t.dir(lib + "WebKit/com.chatter.desktop")
	t.file(lib+"Preferences/com.chatter.desktop.plist", 1234)
	t.file(lib+"Containers/com.notespro.mac/Data/Library/notes.db", 5_000_000)
	t.file(lib+"Group Containers/com.notespro.mac/shared.db", 10_000)
	t.file(lib+"HTTPStorages/com.notespro.mac/httpstorages.sqlite", 8_000)
	t.file(lib+"Preferences/Notes Pro.plist", 900)

	ps := strings.Join([]string{
		"    1  20480 Sun Nov 22 09:00:00 2026 /sbin/launchd",
		"  501 204800 Mon Nov 23 08:00:00 2026 /Applications/Chatter.app/Contents/MacOS/Chatter",
		"  502 102400 Mon Nov 23 07:30:00 2026 /Applications/Chatter.app/Contents/Frameworks/Chatter Helper (GPU).app/Contents/MacOS/Chatter Helper (GPU)",
		"  503  51200 Bad Nov 99 99:99:99 2026 /Applications/Chatter.app/Contents/Frameworks/Chatter Helper.app/Contents/MacOS/Chatter Helper",
		"  600  30000 Thu Nov 19 06:00:00 2026 /Applications/Notes Pro.app/Contents/MacOS/main",
		"  601  10000 Mon Nov 23 09:59:30 2026 /Applications/Notes Pro.app/Contents/XPCServices/Renderer.xpc/Contents/MacOS/Renderer",
		"  700   4000 Mon Nov 23 09:59:00 2026 /Applications/Chatter Two.app/Contents/MacOS/x",
		"  bad  4000 Mon Nov 23 09:59:00 2026 /Applications/Chatter.app/Contents/MacOS/y",
		"  704   4000 short",
	}, "\n") + "\n"
	fake.OnExact("ps", []string{"-axwwo", contractInspectPS}, proc.Response{Result: proc.Result{Stdout: []byte(ps)}})
}

// add places app in the tree and scripts its tools.
func (a ctApp) add(t *ctTree, fake *proc.Fake) {
	app := a.path()
	for _, d := range []string{"Contents/MacOS", "Contents/Resources", "Contents/Frameworks"} {
		t.dir(app + "/" + d)
	}
	for _, d := range a.dirs {
		t.dir(app + "/" + d)
	}
	exeName := "main"
	info := map[string]any{"CFBundleExecutable": exeName}
	if a.noExe {
		delete(info, "CFBundleExecutable")
	}
	for k, v := range a.info {
		info[k] = v
	}
	if v, ok := info["CFBundleExecutable"].(string); ok {
		exeName = v
	}
	t.text(app+"/Contents/Info.plist", `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>main</string>
</dict></plist>
`)
	exe := a.exe
	if exe == "" {
		exe = contractInspectELF
	}
	t.text(app+"/Contents/MacOS/main", exe)
	for _, p := range ctSorted(a.files) {
		t.text(app+"/"+p, a.files[p])
	}
	for _, p := range ctSorted(a.sized) {
		t.file(app+"/"+p, a.sized[p])
	}
	out := func(name string, args []string, r proc.Result) {
		fake.OnExact(name, args, proc.Response{Result: r})
	}
	plist := func(p string, dict map[string]any) {
		b, err := json.Marshal(dict)
		if err != nil {
			panic(err)
		}
		out("plutil", []string{"-convert", "json", "-o", "-", p}, proc.Result{Stdout: b})
	}
	plist(app+"/Contents/Info.plist", info)
	for _, p := range ctSorted(a.plists) {
		dict := a.plists[p]
		t.text(app+"/"+p, "bplist00")
		plist(app+"/"+p, dict)
	}
	if a.xml != "" {
		out("plutil", []string{"-convert", "xml1", "-o", "-", app + "/Contents/Info.plist"}, proc.Result{Stdout: []byte(a.xml)})
	}
	for p, libs := range a.otool {
		out("otool", []string{"-L", app + "/" + p}, proc.Result{Stdout: []byte(ctOtool(app+"/"+p, libs))})
	}
	exePath := app + "/Contents/MacOS/" + exeName
	if a.arch != "" {
		out("file", []string{exePath}, proc.Result{Stdout: []byte(exePath + ": " + a.arch + "\n")})
	}
	sign := a.sign
	if sign == "" {
		sign = app + ": code object is not signed at all\n"
	}
	code := 0
	if strings.HasSuffix(sign, "not signed at all\n") {
		code = 1
	}
	out("codesign", []string{"-dv", "--verbose=4", app}, proc.Result{Stderr: []byte(sign), ExitCode: code})
	if a.ents != "" {
		out("codesign", []string{"-d", "--entitlements", ":-", app}, proc.Result{Stdout: []byte(a.ents), Stderr: []byte("Executable=" + exePath + "\n")})
	} else {
		out("codesign", []string{"-d", "--entitlements", ":-", app}, proc.Result{ExitCode: 1, Stderr: []byte(app + ": code object is not signed at all\n")})
	}
	if a.verify != nil {
		out("codesign", []string{"--verify", app}, *a.verify)
	}
	if a.spctl != nil {
		out("spctl", []string{"--assess", "-v", "--type", "exec", app}, *a.spctl)
	}
}

// contractInspectRun records `spectra args...` through dispatch over apps.
func contractInspectRun(t *testing.T, kind, name string, apps []ctApp, os hostos.Kind, args []string) {
	t.Helper()
	c := contracttest.New(t, kind, name)
	defer withContractLocal(t)()
	defer withContractHostOS(os)()
	// One scan worker reports failures in path order; with more, Go's order
	// is whichever bundle finishes first.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	t.Setenv("HOME", contractInspectHome)
	t.Setenv("SPECTRA_DEBUG", "")
	tree := newCtTree("/")
	fake := proc.NewFake()
	contractInspectHost(tree, fake)
	tree.dir("/Applications/Utilities")
	for _, a := range apps {
		a.add(tree, fake)
	}
	tree.dir("/Applications/NotABundle")
	tree.text("/Applications/Utilities/Readme.txt", "x")
	tree.text("/Applications/File.app", "not a directory")
	rec := &contracttest.Recorder{Inner: fake}
	now := contractProcTime(t)
	fsRestore := detect.SetFSForTest(ctDetectFS{ctFS{tree}})
	defer fsRestore()
	origDetect, origReadDir := inspectDetect, inspectReadDir
	defer func() { inspectDetect, inspectReadDir = origDetect, origReadDir }()
	inspectReadDir = ctFS{tree}.ReadDir
	inspectDetect = func(p string, o detect.Options) (detect.Result, error) {
		o.Runner = rec
		o.Now = func() time.Time { return now }
		o.SealCache = nil
		o.Gatekeeper = detect.NewGatekeeperAssessor(15*time.Second, 24*time.Hour, func() time.Time { return now })
		return detect.DetectWith(p, o)
	}
	c.Input(t, map[string]any{
		"args": args, "os": os.String(), "now": contractProcNow, "tz_offset": contractProcTZ,
		"env": map[string]string{"HOME": contractInspectHome},
	})
	tree.write(t, c)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	rec.SaveSorted(t, c)
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// ctSorted is m's keys in order, so the tree's inode numbers are stable.
func ctSorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func contractInspectSlug(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, " ", "-"))
}

// TestContractInspectCases records `spectra inspect` on each synthetic
// bundle, JSON and verbose text, plus plain text, --network,
// --assess-gatekeeper, several paths with failures, the flag-only default
// dispatch, its flag errors and the Linux refusal. Replayed by
// crates/cli/tests/contract.rs.
func TestContractInspectCases(t *testing.T) {
	apps := contractInspectApps()
	byName := map[string]ctApp{}
	for _, a := range apps {
		byName[a.name] = a
	}
	for _, a := range apps {
		slug := contractInspectSlug(a.name)
		contractInspectRun(t, "inspect", "json-"+slug, []ctApp{a}, hostos.Darwin, []string{"inspect", "--json", a.path()})
		contractInspectRun(t, "inspect", "text-"+slug, []ctApp{a}, hostos.Darwin, []string{"inspect", "-v", a.path()})
	}
	pick := func(names ...string) []ctApp {
		out := make([]ctApp, 0, len(names))
		for _, n := range names {
			out = append(out, byName[n])
		}
		return out
	}
	some := pick("Chatter", "Notes Pro", "Ledger", "Pixelate", "Raycastish", "Wailsy")
	paths := func(as []ctApp) []string {
		out := make([]string, 0, len(as))
		for _, a := range as {
			out = append(out, a.path())
		}
		sort.Sort(sort.Reverse(sort.StringSlice(out)))
		return out
	}
	scenarios := []struct {
		name string
		apps []ctApp
		os   hostos.Kind
		args []string
	}{
		{"text-plain", some, hostos.Darwin, append([]string{"inspect"}, paths(some)...)},
		{"json-many", some, hostos.Darwin, append([]string{"inspect", "--json"}, paths(some)...)},
		{"json-network", pick("Chatter", "WebShell"), hostos.Darwin, []string{"inspect", "--json", "--network", "/Applications/Chatter.app", "/Applications/WebShell.app"}},
		{"text-network", pick("Chatter"), hostos.Darwin, []string{"inspect", "-v", "-network", "/Applications/Chatter.app"}},
		{"json-assess", some, hostos.Darwin, append([]string{"inspect", "--json", "--assess-gatekeeper"}, paths(some)...)},
		{"text-assess", some, hostos.Darwin, append([]string{"inspect", "-v", "--assess-gatekeeper"}, paths(some)...)},
		{"json-failures", pick("Mystery"), hostos.Darwin, []string{"inspect", "--json", "/Applications/Missing.app", "/Applications/NotABundle", "/Applications/File.app", "/Applications/Mystery.app", "relative.app"}},
		{"text-failures", pick("Mystery"), hostos.Darwin, []string{"inspect", "/Applications/Missing.app", "/Applications/Mystery.app"}},
		{"json-all-fail", nil, hostos.Darwin, []string{"inspect", "--json", "/Applications/Missing.app"}},
		{"default-dispatch", pick("Ledger"), hostos.Darwin, []string{"--json", "/Applications/Ledger.app"}},
		{"default-dispatch-text", pick("Ledger"), hostos.Darwin, []string{"-v", "/Applications/Ledger.app"}},
		{"flag-help", nil, hostos.Darwin, []string{"inspect", "-h"}},
		{"flag-unknown", nil, hostos.Darwin, []string{"inspect", "--nope", "/Applications/X.app"}},
		{"flag-bad-bool", nil, hostos.Darwin, []string{"inspect", "--json=maybe", "/Applications/X.app"}},
		{"usage-no-paths", nil, hostos.Darwin, []string{"inspect", "--json"}},
		{"usage-bare-flags", nil, hostos.Darwin, []string{"-v"}},
		{"linux-help", nil, hostos.Linux, []string{"inspect", "-h"}},
		{"linux-json", nil, hostos.Linux, []string{"inspect", "--json", "/Applications/X.app"}},
		{"linux-text", nil, hostos.Linux, []string{"inspect", "/Applications/X.app"}},
		{"linux-default", nil, hostos.Linux, []string{"-json", "/Applications/X.app"}},
	}
	for _, sc := range scenarios {
		contractInspectRun(t, "inspect", sc.name, sc.apps, sc.os, sc.args)
	}
}

// TestContractListCases records `spectra list`: inspect --all over
// /Applications and /Applications/Utilities. Replayed by
// crates/cli/tests/contract.rs.
func TestContractListCases(t *testing.T) {
	all := contractInspectApps()
	byName := map[string]ctApp{}
	for _, a := range all {
		byName[a.name] = a
	}
	util := byName["Swifty"]
	util.name = "Utilities/Swifty"
	apps := []ctApp{byName["Chatter"], byName["Ledger"], byName["Composer"], byName["Ghost"], util}
	scenarios := []struct {
		name string
		apps []ctApp
		os   hostos.Kind
		args []string
	}{
		{"json", apps, hostos.Darwin, []string{"list", "--json"}},
		{"text", apps, hostos.Darwin, []string{"list"}},
		{"text-verbose", apps, hostos.Darwin, []string{"list", "-v"}},
		{"json-extra-path", apps, hostos.Darwin, []string{"list", "--json", "/Applications/Utilities/Swifty.app", "/Applications/Missing.app"}},
		{"json-empty", nil, hostos.Darwin, []string{"list", "--json"}},
		{"inspect-all", apps, hostos.Darwin, []string{"inspect", "--all", "--json"}},
		{"flag-help", nil, hostos.Darwin, []string{"list", "-h"}},
		{"flag-unknown", nil, hostos.Darwin, []string{"list", "--bogus"}},
		{"linux-json", nil, hostos.Linux, []string{"list", "--json"}},
		{"linux-text", nil, hostos.Linux, []string{"list"}},
		{"linux-help", nil, hostos.Linux, []string{"list", "-h"}},
	}
	for _, sc := range scenarios {
		contractInspectRun(t, "list", sc.name, sc.apps, sc.os, sc.args)
	}
}
