// Human verification window (velia-captcha).
//
// Usage: qml captcha.qml -- <url-file>
// <url-file> is a 0600 file, so the token stays out of argv. Line 1 is a
// per-run nonce, line 2 the page URL. Run with QML_XHR_ALLOW_FILE_READ=1 and QT_FORCE_STDERR_LOGGING=1.
//
// The QML runtime cannot write to stdout, so the lines below go to stderr:
//   VELIA_READY                       the URL file was read and can be deleted
//   VELIA_HV <nonce> {"token":"...","type":"captcha"}   the page produced a token
//   VELIA_HV_ERROR <reason>           the window cannot work
//   VELIA_HV_LOAD_FAILED <code>       the page never loaded
//
// The injected bridge accepts two messages:
// - win-app's CAPTCHA page (HumanVerificationOverlayView.xaml.cs,
//   WebView2_WebMessageReceived): {type: "pm_captcha", token, height}, sent by
//   the top-level document with window.chrome.webview.postMessage, which
//   WebView2 hands over as JSON;
// - verify.proton.me (WebClients broadcast.ts, Verify.tsx): the JSON string
//   {type: "HUMAN_VERIFICATION_SUCCESS", payload: {token, type}} sent with
//   window.parent.postMessage, taken only when payload.type is "captcha".
// The token type sent back to the API is always "captcha"
// (HumanVerificationHandler.cs). The bridge takes messages only from the
// origin of the CAPTCHA page, https://vpn-api.proton.me (with a file: page
// of the tests, from that page's origin, file://): never from a frame of the
// CAPTCHA provider or of anyone else.
import QtQuick
import QtQuick.Window
import QtWebEngine

Window {
    id: root

    width: 480
    height: 640
    visible: true
    title: "Human verification"

    property bool allowFile: false
    property string nonce: ""

    // The CAPTCHA page's host and origin (velia_captcha::CAPTCHA_PAGE).
    readonly property string captchaHost: "vpn-api.proton.me"
    readonly property string captchaOrigin: "https://" + captchaHost

    function hostAllowed(host) {
        return host === captchaHost
    }

    function mainFrameAllowed(url) {
        var s = url.toString()
        if (s === "about:blank")
            return true
        if (s.indexOf("file://") === 0)
            return root.allowFile
        var m = /^https:\/\/([^\/:?#@]+)(?::443)?(?:[\/?#]|$)/.exec(s)
        return m !== null && hostAllowed(m[1].toLowerCase())
    }

    function fail(reason) {
        console.warn("VELIA_HV_ERROR " + reason)
        Qt.exit(1)
    }

    Component.onCompleted: {
        var args = Qt.application.arguments
        var path = args.length > 0 ? args[args.length - 1] : ""
        if (path === "" || path === "--") {
            fail("missing url file")
            return
        }
        var xhr = new XMLHttpRequest()
        xhr.open("GET", "file://" + path, false)
        try {
            xhr.send()
        } catch (e) {
            fail("cannot read url file")
            return
        }
        var lines = xhr.responseText.split("\n")
        root.nonce = lines[0].trim()
        var url = lines.slice(1).join("\n").trim()
        if (root.nonce === "") {
            fail("missing nonce")
            return
        }
        if (url === "") {
            fail("empty url")
            return
        }
        if (!view.profile.offTheRecord) {
            fail("the web profile is not off the record")
            return
        }
        root.allowFile = url.indexOf("file://") === 0
        if (!mainFrameAllowed(url)) {
            fail("url origin not allowed")
            return
        }
        var bridge = WebEngine.script()
        bridge.name = "velia-hv-bridge"
        bridge.injectionPoint = WebEngineScript.DocumentCreation
        bridge.worldId = WebEngineScript.ApplicationWorld
        bridge.runsOnSubFrames = false
        bridge.sourceCode = root.bridgeScript(root.nonce, root.allowFile ? "file://" : root.captchaOrigin)
        var shim = WebEngine.script()
        shim.name = "velia-hv-shim"
        shim.injectionPoint = WebEngineScript.DocumentCreation
        shim.worldId = WebEngineScript.MainWorld
        shim.runsOnSubFrames = false
        shim.sourceCode = root.shimScript
        view.userScripts.collection = [bridge, shim]
        console.warn("VELIA_READY")
        view.url = url
    }

    // Runs in the isolated world: page scripts cannot read the nonce, so they
    // cannot forge the console line that ends the window.
    function bridgeScript(nonce, origin) {
        return "(function () {\n"
            + "  var nonce = " + JSON.stringify(nonce) + ";\n"
            + "  var allowed = " + JSON.stringify(origin) + ";\n"
            + "  function fromAllowedOrigin(origin) {\n"
            + "    return origin === allowed;\n"
            + "  }\n"
            + "  function tokenOf(m) {\n"
            + "    if (typeof m === 'string') { try { m = JSON.parse(m); } catch (e) { return null; } }\n"
            + "    if (!m || typeof m !== 'object') return null;\n"
            + "    if (m.type === 'pm_captcha') return m.token;\n"
            + "    if (m.type === 'HUMAN_VERIFICATION_SUCCESS' && m.payload && m.payload.type === 'captcha')\n"
            + "      return m.payload.token;\n"
            + "    return null;\n"
            + "  }\n"
            + "  function emit(m) {\n"
            + "    var token = tokenOf(m);\n"
            + "    if (typeof token !== 'string' || token === '') return;\n"
            + "    console.log('VELIA_HV ' + nonce + ' ' + JSON.stringify({ token: token, type: 'captcha' }));\n"
            + "  }\n"
            + "  window.addEventListener('message', function (e) {\n"
            + "    if (fromAllowedOrigin(e.origin)) emit(e.data);\n"
            + "  });\n"
            + "})();\n"
    }

    // Runs in the page's world: win-app's WebView2 receives the token through
    // window.chrome.webview.postMessage, which hands the message to the bridge
    // as JSON, as WebView2 does. verify.proton.me sends nothing when
    // window.chrome.webview exists (broadcast.ts, case "webview"), so the shim
    // stays out of it and of its test fixture (file: pages named hv_verify*).
    readonly property string shimScript: "(function () {\n"
        + "  if (location.hostname === 'verify.proton.me') return;\n"
        + "  if (location.protocol === 'file:' && /\\/hv_verify[^\\/]*$/.test(location.pathname)) return;\n"
        + "  window.chrome = window.chrome || {};\n"
        + "  window.chrome.webview = {\n"
        + "    postMessage: function (m) { window.postMessage(JSON.stringify(m), '*'); },\n"
        + "    addEventListener: function () {}, removeEventListener: function () {}\n"
        + "  };\n"
        + "})();\n"

    WebEngineView {
        id: view

        anchors.fill: parent
        // Nothing of the page stays on disk: no cookies, cache or storage.
        profile: WebEngineProfile {
            offTheRecord: true
            httpCacheType: WebEngineProfile.MemoryHttpCache
            persistentCookiesPolicy: WebEngineProfile.NoPersistentCookies
            onDownloadRequested: function (download) {
                download.cancel()
            }
        }
        settings.javascriptCanAccessClipboard: false
        settings.javascriptCanOpenWindows: false
        settings.pluginsEnabled: false

        onNavigationRequested: function (request) {
            // Sub-frames (the CAPTCHA provider) only need HTTPS; the top-level
            // page may only be on proton.me.
            var ok = request.isMainFrame
                ? root.mainFrameAllowed(request.url)
                : request.url.toString().indexOf("https://") === 0
                  || request.url.toString() === "about:blank"
            if (!ok)
                request.action = WebEngineNavigationRequest.IgnoreRequest
        }

        // The page never loaded (no network, a blocked host, the kill
        // switch): say so and end, so the app tells "could not load" from
        // "not completed". A later failure (a link) leaves the window open.
        property bool loadedOnce: false

        onLoadingChanged: function (loadingInfo) {
            if (loadingInfo.status === WebEngineView.LoadSucceededStatus) {
                view.loadedOnce = true
            } else if (loadingInfo.status === WebEngineView.LoadFailedStatus && !view.loadedOnce) {
                console.warn("VELIA_HV_LOAD_FAILED " + loadingInfo.errorCode)
                Qt.exit(1)
            }
        }

        // Everything the page may ask of the desktop is refused: file
        // pickers, JavaScript dialogs, new windows, permissions, the context
        // menu, logins and certificates.
        onFileDialogRequested: function (request) {
            request.accepted = true
            request.dialogReject()
        }
        onJavaScriptDialogRequested: function (request) {
            request.accepted = true
            request.dialogReject()
        }
        onColorDialogRequested: function (request) {
            request.accepted = true
            request.dialogReject()
        }
        onAuthenticationDialogRequested: function (request) {
            request.accepted = true
            request.dialogReject()
        }
        onNewWindowRequested: function (request) {
            // Not opened: nothing to do.
        }
        onPermissionRequested: function (permission) {
            permission.deny()
        }
        onContextMenuRequested: function (request) {
            request.accepted = true
        }
        onSelectClientCertificate: function (selection) {
            selection.selectNone()
        }

        onJavaScriptConsoleMessage: function (level, message, lineNumber, sourceID) {
            if (message.indexOf("VELIA_HV " + root.nonce + " ") === 0) {
                console.warn(message.replace(/[\r\n]/g, " "))
                Qt.quit()
            }
        }
    }
}
