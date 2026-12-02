// macOS-only renderer check using the shipped HTML, navigation code and CSS.
// No vault is opened: synthetic breadcrumbs are isolated for geometry checks
// and snapshots. This checks WKWebView layout, not the complete Tauri shell.
// Run from the repository root:
//   swift tests/uat/native-crumbs.swift [artifact-directory]
import AppKit
import WebKit

let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
let artifacts = URL(fileURLWithPath: CommandLine.arguments.dropFirst().first ?? "test-results/native-crumbs")
try FileManager.default.createDirectory(at: artifacts, withIntermediateDirectories: true)
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let configuration = WKWebViewConfiguration()
configuration.websiteDataStore = .nonPersistent()
let web = WKWebView(frame: NSRect(x: 0, y: 0, width: 1280, height: 800), configuration: configuration)
let window = NSWindow(contentRect: web.frame, styleMask: [.titled], backing: .buffered, defer: false)
window.contentView = web
window.orderFront(nil)

final class Check: NSObject, WKNavigationDelegate {
    var index = 0
    let widths = [1280, 980, 820, 360]
    func fail(_ text: String) { fputs(text + "\n", stderr); exit(1) }
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        webView.evaluateJavaScript("nav.showingEntry('private', 'Work/Email/Mail'); const nativeCrumbs = document.getElementById('crumbs'); document.body.replaceChildren(nativeCrumbs);") { _, error in
            if let error = error { self.fail(String(describing: error)) }
            self.check()
        }
    }
    func check() {
        let width = widths[index]
        window.setContentSize(NSSize(width: width, height: 800))
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
            web.evaluateJavaScript("""
            (() => {
              const items = [...document.querySelectorAll('#crumb-trail > li')].filter(n => n.getBoundingClientRect().width > 0);
              const boxes = items.map(item => { const t = item.querySelector('.crumb-text, .crumb-link'), b = t.getBoundingClientRect(); return {text:t.textContent,left:b.left,right:b.right,top:b.top,height:b.height,full:t.scrollWidth <= t.clientWidth + 1}; });
              if (items.length !== (innerWidth <= 600 ? 1 : 4)) throw Error('wrong visible breadcrumb count: ' + items.length);
              if (boxes.some(b => !b.full)) throw Error('clipped breadcrumb');
              for (let i=1; i<items.length; i++) {
                if (getComputedStyle(items[i].querySelector('.crumb-sep'), '::before').content !== '\"›\"') throw Error('missing separator');
                if (boxes[i].left - boxes[i-1].right < 8 || Math.abs(boxes[i].top-boxes[i-1].top) >= boxes[i].height) throw Error('overlapping breadcrumbs');
              }
              return JSON.stringify({width:innerWidth,renderer:navigator.userAgent,boxes});
            })()
            """) { value, error in
                if let error = error { self.fail(String(describing: error)) }
                print(value ?? "missing result")
                web.takeSnapshot(with: nil) { image, error in
                    guard let data = image?.tiffRepresentation, let bitmap = NSBitmapImageRep(data: data), let png = bitmap.representation(using: .png, properties: [:]) else { self.fail("snapshot failed: \(String(describing:error))"); return }
                    do { try png.write(to: artifacts.appendingPathComponent("native-crumbs-\(width).png")) } catch { self.fail(String(describing:error)) }
                    self.index += 1
                    if self.index == self.widths.count { print("Native WKWebView breadcrumbs passed at all four widths"); exit(0) }
                    self.check()
                }
            }
        }
    }
}
let check = Check()
web.navigationDelegate = check
let ui = root.appendingPathComponent("crates/vor-desktop/ui")
web.loadFileURL(ui.appendingPathComponent("index.html"), allowingReadAccessTo: ui)
DispatchQueue.main.asyncAfter(deadline: .now() + 30) { fputs("native breadcrumb check timed out\n", stderr); exit(1) }
app.run()
