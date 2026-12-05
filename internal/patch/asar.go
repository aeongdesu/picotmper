package patch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"picotmper/internal/backup"
)

const (
	asarVersionCallPrefix = `ac("InitializePICOConnectInfoEvent",JSON.stringify(s))}(`
	asarVersionOrigExpr   = `l.app.getVersion()`
	asarVersionCallSuffix = `,`
	teaZeroHostHex        = "68z74z74z70z3az2fz2fz30z2ez30z2ez30z2ez30"
)

type asarRule struct {
	name    string
	orig    string
	patched string
}

var asarStaticRules = []asarRule{
	{
		name:    "hmd-request-connect version check",
		orig:    `let n=!0,i=l.app.getVersion().split("."),s=r.appVersionName.split(".");if(s.length<2)n=!1;else for(let e=0;e<2;e++)if(i[e]!==s[e]){n=!1;break}`,
		patched: `let n=!0,i=l.app.getVersion().split("."),s=r.appVersionName.split(".");/*pm:ver*/`,
	},
	{
		name:    "force guest mode loader",
		orig:    `function q(){let e={guestMode:!1};if(h.existsSync(y()+"security.json")){let t=JSON.parse(O("security",y()+"security.json",JSON.stringify(e)));e.guestMode="guestMode"in t&&t.guestMode,G(e)}else v.info(` + "`file: ${y()}security.json does not exists`" + `),P(e);return e}`,
		patched: `function q(){/*pm:guest*/return{guestMode:!0}}`,
	},
	{
		name:    "offline initial account state",
		orig:    `Wu={loginFlag:!1,userId:"0",userName:"",autoConnect:!1,privateAccessFlag:!0},Xu=!1`,
		patched: `Wu={loginFlag:!1,userId:"0",userName:"",autoConnect:!1,privateAccessFlag:!1},Xu=!0`,
	},
	{
		name:    "skip SSO profile fetch",
		orig:    `function ca(){const e=_.get("encryptedUserToken");if(!e)return v.info("skip get user profile because encryptedUserToken is empty"),Promise.resolve(null);let t="";try{t=l.safeStorage.decryptString(Buffer.from(e,"base64"))}catch(e){return v.error(` + "`decrypt user token failed, clear cached token, err=${e}`" + `),_.set("encryptedUserToken",""),_.set("currentUser",JSON.stringify({user_id:0})),Promise.resolve(null)}if(!t)return v.warn("skip get user profile because decrypted token is empty"),Promise.resolve(null);return sa.get("https://pico-streaming-sso.picoxr.com/passport/account/info/v2/",{headers:{"sdk-version":"2",[oa]:t,"Accept-Encoding":"gzip,deflate,compress"}}).then(e=>(v.info(` + "`get user profile resp, data: ${JSON.stringify(e.data)}`" + `),e.data.data)).catch(e=>(v.error("get user profile failed: ",e),null))}`,
		patched: `function ca(){/*pm:sso*/return Promise.resolve(null)}`,
	},
	{
		name:    "disable first-install login screen",
		orig:    `l.ipcMain.handle("get-first-install-flag",e=>td)`,
		patched: `l.ipcMain.handle("get-first-install-flag",e=>!1)`,
	},
	{
		name:    "offline site status check",
		orig:    `l.ipcMain.handle("check-site-status",(e,t)=>(0,i.__awaiter)(this,void 0,void 0,function*(){v.info(` + "`[runtime-check] starting site status check, page=${Gp}, site=${t}, timestamp=${Date.now()}`" + `);let e=yield u.inetChecksite(t);return v.info(` + "`[runtime-check] site status result, site=${t}, ok=${e.ok}, raw=${JSON.stringify(e)}, timestamp=${Date.now()}`" + `),e.ok}))`,
		patched: `l.ipcMain.handle("check-site-status",()=>Promise.resolve(!1))`,
	},
	{
		name:    "disable login IPC frame",
		orig:    `l.ipcMain.on("login",e=>{Gu.webContents.send("show-login-frame","back")})`,
		patched: `l.ipcMain.on("login",()=>{/*pm:login*/})`,
	},
	{
		name:    "disable private discovery login prompt",
		orig:    `"private"!==t||Wu.loginFlag||Gu.webContents.send("show-login-frame","back")`,
		patched: `/*pm:disc*/0`,
	},
	{
		name:    "neuter hex TeaSDK report URLs",
		orig:    `t.ReportURL={cn:"68z74z74z70z73z3az2fz2fz6dz63z73z2ez7az69z6az69z65z61z70z69z2ez63z6fz6d",sg:"68z74z74z70z73z3az2fz2fz73z67z61z6cz69z2dz6dz63z73z2ez62z79z74z65z6fz76z65z72z73z65z61z2ez63z6fz6d",va:"68z74z74z70z73z3az2fz2fz6dz61z6cz69z76z61z2dz6dz63z73z2ez62z79z74z65z6fz76z65z72z73z65z61z2ez63z6fz6d"}`,
		patched: `t.ReportURL={cn:"` + teaZeroHostHex + `",sg:"` + teaZeroHostHex + `",va:"` + teaZeroHostHex + `"}`,
	},
	{
		name:    "neuter plain TeaSDK report URLs",
		orig:    `t.ReportURL={cn:"https://mcs.zijieapi.com",sg:"https://sgali-mcs.byteoversea.com",va:"https://maliva-mcs.byteoversea.com"}`,
		patched: `t.ReportURL={cn:"http://0.0.0.0",sg:"http://0.0.0.0",va:"http://0.0.0.0"}`,
	},
	{
		name:    "disable TeaSDK start",
		orig:    `start(){const{app_id:e,channel:t,logLevel:r,debug:n,offline_support:i,channel_domain:s,cache_max_number:o,interval_duration:c,hold_duration:l,init_wait:h,enable_trace:g,enable_local_webid:y,request_webid_timeout:v}=this.configuration;`,
		patched: `start(){/*pm:tea*/return;let e,t,r,n,i,s,o,c,l,h,g,y,v;`,
	},
	{
		name:    "disable TeaSDK event collectors",
		orig:    `function ge(e,t){v.info(` + "`report tracking data, key: ${e}, params: ${JSON.stringify(t)}`" + `),Z.collect({name:e,event:t})}function ye(e){v.info(` + "`report tracking data, key: pico_usb_fault_event, params: ${JSON.stringify(e)}`" + `),ee.collect({name:"pico_usb_fault_event",event:e})}`,
		patched: `function ge(){/*pm:ge*/}function ye(){}`,
	},
	{
		name:    "disable TeaSDK common config",
		orig:    `function be(e){v.info(` + "`tea common config: ${JSON.stringify(e,null,\"\\t\")}`" + `),Z.config(e),ee!==Z&&ee.config(e)}`,
		patched: `function be(){/*pm:be*/}`,
	},
	{
		name:    "skip Electron parfait and crash reporter init",
		orig:    `l.parfait.init({appID:f[Y],deviceID:yt(),userID:yt(),host:"https://pc-mon.zijieapi.com",appVersion:l.app.getVersion(),osVersion:s.release(),listenCrash:!0,debug:Vu}).then(e=>{v.info(` + "`init parfait result: ${e}`" + `)}).catch(e=>{v.error(` + "`failed to init parfait, err: ${e}`" + `)}),l.ttCrashReporter.init({enable:!0,appID:f[Y],deviceID:yt(),userID:yt(),host:"https://pc-mon.zijieapi.com",appVersion:l.app.getVersion()}).then(e=>{v.info(` + "`init tt crash reporter result: ${e}`" + `)}).catch(e=>{v.error(` + "`failed to init tt crash reporter, err: ${e}`" + `)}),l.ttCrashReporter.addCrashContext("guid",yt())`,
		patched: `/*pm:parfait*/0`,
	},
	{
		name:    "block remote streaming log upload",
		orig:    `v.info(` + "`handling pc-upload-streaming-logs command, payload: ${JSON.stringify(t)}`" + `);`,
		patched: `/*pm:logup*/return;`,
	},
	{
		name:    "block cloud settings and update HTTP GET",
		orig:    `let n=e;for(const e of t)n+=` + "`&${e.key}=${e.value}`" + `;return v.info(` + "`starting get request, url: ${n}`" + `),`,
		patched: `return Promise.reject(new Error("offline"));let n=e;`,
	},
	{
		name:    "block external renderer HTTP/HTTPS requests",
		orig:    `const m="https://sso.picoxr.com",g="https://pico-streaming-sso.picoxr.com",y={urls:[g+"/*"]};l.session.defaultSession.webRequest.onBeforeSendHeaders(y,(e,t)=>{e.requestHeaders.Referer=g,t({requestHeaders:e.requestHeaders})});const b={urls:[m+"/*"]};l.session.defaultSession.webRequest.onBeforeSendHeaders(b,(e,t)=>{e.requestHeaders.Origin=m,e.requestHeaders.Referer=m,v.debug(` + "`[onBeforeSendHeaders] filtered web request: ${JSON.stringify(e.requestHeaders)}`" + `),t({cancel:!1,requestHeaders:e.requestHeaders})}),l.session.defaultSession.webRequest.onHeadersReceived(b,(e,t)=>{e.responseHeaders["access-control-allow-origin"]=[Vu?"http://127.0.0.1:3000":" file://*"],e.responseHeaders["timing-allow-origin"]=["*"],v.debug(` + "`[onHeadersReceived] filtered web response: ${JSON.stringify(e.responseHeaders)}`" + `),t({responseHeaders:e.responseHeaders})})`,
		patched: `l.session.defaultSession.webRequest.onBeforeRequest({urls:["http://*/*","https://*/*"]},(e,t)=>{t({cancel:!/^https?:\/\/(127\.0\.0\.1|localhost)(:|\/|$)/i.test(e.url)})})`,
	},
	{
		name:    "disable auto-update timer",
		orig:    `yield r.startAutoCheckUpdate(3e3)`,
		patched: `/*pm:upd*/void 0`,
	},
	{
		name:    "disable global Windows shortcuts",
		orig:    `"darwin"===process.platform?l.globalShortcut.register("Option+Command+I",()=>!1):l.globalShortcut.register("Control+Shift+I",()=>!1),l.globalShortcut.register("Cmd+Q",()=>{_p?Gu.webContents.send("close-app-confirm"):od()}),"darwin"===process.platform?l.globalShortcut.register("Control+Cmd+K",()=>{v.info("Control+Cmd+K pressed"),wc()}):l.globalShortcut.register("Control+Alt+K",()=>{v.info("Control+Alt+K pressed"),wc()})`,
		patched: `/*pm:keys*/0`,
	},
	{
		name:    "clamp legacy game resolutions",
		orig:    `e.game.resolution=String(D(e.game.resolution,["smooth","sd","hd","ultra","uhd","uhdplus","legend","legendplus"],"sd"))`,
		patched: `e.game.resolution=String(D(e.game.resolution,["smooth","sd","hd","ultra","uhd","uhdplus"],"uhdplus"))/*pm:res*/`,
	},
	{
		name:    "clamp game bitDepth to 8-bit",
		orig:    `e.game.bitDepth=Number(D(e.game.bitDepth,[8,10],8))`,
		patched: `/*pm:b8*/e.game.bitDepth=8`,
	},
	{
		name:    "disable HEVC 10-bit capability",
		orig:    `function rp(){var e;return!("win32"!==process.platform||!Ac("hevc"))&&((null===(e=Ju.gpus)||void 0===e?void 0:e.length)||(Ju=hl()),Ju.gpus.some(e=>{const t=e.toUpperCase();return t.includes("NVIDIA")||t.includes("AMD")||t.includes("RADEON")}))}`,
		patched: `function rp(){/*pm:hevc10*/return!1}`,
	},
	{
		name:    "clamp legacy colorMode",
		orig:    `e.game.hasOwnProperty("colorMode")||(e.game.colorMode="default"),e.game.hasOwnProperty("frameBuffer")||(e.game.frameBuffer=!0)`,
		patched: `/*pm:cm*/e.game.colorMode=D(e.game.colorMode,["rec2020","hsv1_4"],"default"),"frameBuffer"in e.game||(e.game.frameBuffer=!0)`,
	},
	{
		name:    "disable cross-device clipboard on load",
		orig:    `e.desktop.hasOwnProperty("clipboard")||(e.desktop.clipboard=!1)`,
		patched: `/*pm:clip*/e.desktop.clipboard=!1`,
	},
	{
		name:    "disable desktop spatial audio default",
		orig:    `micDenoise:!0,desktopSpatialAudioEnabled:!0`,
		patched: `micDenoise:!0,desktopSpatialAudioEnabled:!1`,
	},
	{
		name:    "disable desktop spatial audio on load",
		orig:    `e.audio.hasOwnProperty("desktopSpatialAudioEnabled")||(e.audio.desktopSpatialAudioEnabled=!0)`,
		patched: `/*pm:spaud*/e.audio.desktopSpatialAudioEnabled=!1`,
	},
	{
		name:    "disable wireless connect confirm default",
		orig:    `closeToTray:!0,confirmWirelessConnect:!0,autoKmReverseControl:!1`,
		patched: `closeToTray:!0,confirmWirelessConnect:!1,autoKmReverseControl:!1`,
	},
	{
		name:    "disable unsupported general toggles on load",
		orig:    `e.general.hasOwnProperty("confirmWirelessConnect")||(e.general.confirmWirelessConnect=!0),e.general.hasOwnProperty("autoKmReverseControl")||(e.general.autoKmReverseControl=!1)`,
		patched: `/*pm:gen*/e.general.confirmWirelessConnect=!1,e.general.autoKmReverseControl=!1`,
	},
	{
		name:    "disable PICOXR developer mode on load",
		orig:    `e.lab.hasOwnProperty("developerMode")||(e.lab.developerMode=!1)`,
		patched: `/*pm:dev*/e.lab.developerMode=!1`,
	},
	{
		name:    "disable DP-PCVR mode on load",
		orig:    `e.lab.hasOwnProperty("dpvrMode")||(e.lab.dpvrMode=!1)`,
		patched: `/*pm:dpvr*/e.lab.dpvrMode=!1`,
	},
	{
		name:    "disable DP-PCVR cloud setting IPC",
		orig:    `l.ipcMain.handle("apply-dpvr-cloud-setting",()=>!!la.IsRemoteConfigCodeSwitchEnabled("EnableDpPcvrUI",false)||!!Hu.lab.dpvrMode&&(Ep?(v.info("block dpvr cloud disable during steamvr streaming"),!1):(Hu.lab.dpvrMode=!1,I(Hu),gc({game:lp(Hu)}),Gu.webContents.send("set-settings-state",Hu,Wu.loginFlag,Xu),!1)))`,
		patched: `l.ipcMain.handle("apply-dpvr-cloud-setting",()=>/*pm:dpc*/!1)`,
	},
	{
		name:    "disable VST chroma key in sanitizer",
		orig:    `return{enabled:Boolean(e.enabled),algorithm:`,
		patched: `return{/*pm:ck*/enabled:!1,algorithm:`,
	},
}

var asarRendererRules = []asarRule{
	{
		name:    "hide extreme game resolutions",
		orig:    `,{id:"legend",desc:Q.pico_connect_settings_resolution_legend_new,value:4320,gpuModel:"RTX 4090 / RX 7900-XTX",recommendedBitrate:150},{id:"legendplus",desc:Q.pico_connect_settings_resolution_legendplus_new,value:5184,gpuModel:"RTX 4090 / RX 7900-XTX",recommendedBitrate:150}`,
		patched: `/*pm:ui:res*/`,
	},
	{
		name:    "hide HEVC 10-bit codec option",
		orig:    `,{id:"hevc10",value:Q.set_codec_hevc_10bit,disabled:!j}`,
		patched: `/*pm:ui:h10*/`,
	},
	{
		name:    "hide unsupported color mode off option",
		orig:    `{id:"none",value:Q.pico_connect_settings_color_enhancement_none,subtitle:"",disabled:!1},`,
		patched: `/*pm:ui:cm*/`,
	},
	{
		name:    "hide VST chroma key setting",
		orig:    `R.createElement("div",{className:xU["vst-chroma-key-rect"],style:S?{opacity:.3,pointerEvents:"none"}:void 0},R.createElement("div",{className:xU["vst-chroma-key-header"]},R.createElement("div",{className:xU["vst-chroma-key-title"]},Q.set_lab_vst_chroma_key),R.createElement(J.dO,{className:xU["vst-chroma-key-switch"],checked:aV.enabled,disabled:S,onChange:function(V){return cV({enabled:V})}})),R.createElement("div",{className:xU["vst-chroma-key-desc"]},Q.set_lab_vst_chroma_key_desc),aV.enabled?R.createElement("div",{className:xU["vst-chroma-key-body"]},R.createElement("div",{className:xU["vst-chroma-key-preset-row"]},rV.slice(0,7).map(function(V){return CV(V,"".concat(xU["vst-chroma-key-preset-button"]," ").concat(yV(V)===yV(vV)?xU["vst-chroma-key-preset-button-selected"]:""),function(){return IV(V)})}),R.createElement("div",{className:xU["vst-chroma-key-entry"]},CV(vV,xU["vst-chroma-key-more-button"],function(){return KV()}),R.createElement("button",{type:"button",className:xU["vst-chroma-key-entry-arrow"],onClick:function(){return KV()}},"›")))):null)`,
		patched: `/*pm:ui:ck*/!1`,
	},
	{
		name:    "hide desktop anti-flicker strength",
		orig:    `R.createElement(CU,{id:"mipmap-bias",settingsName:Z.pico_connect_settings_text_mipmap_bias,settingsDesc:Z.pico_connect_settings_text_mipmap_bias_desc,rectStyle:{borderRadius:8},hasSwitch:!1,switchStatus:null,setSwitchStatus:null,sliderStyle:{width:535,height:32},value:U.mipmapBias,setValue:function(V){N(["mipmapBias"],V)},format:function(V){return V},parse:function(V){return V},minValue:-1,maxValue:.5,step:.01,recommendedValue:-.25,marks:[],isMarkVisible:!1,unit:""})`,
		patched: `/*pm:ui:mip*/!1`,
	},
	{
		name:    "hide cross-device clipboard",
		orig:    `R.createElement(IU,{id:"clipboard",settingsName:Z.bsa3_setting_cross_device_clipboard_text,settingsDesc:Z.bsa3_setting_cross_device_clipboard_text_desc,rectStyle:Object.assign(Object.assign({},LU),{borderRadius:"8px"}),switchStatus:U.clipboard,setSwitchStatus:function(V){N(["clipboard"],V,!1)},onSwitchChange:function(V){}})`,
		patched: `/*pm:ui:clip*/!1`,
	},
	{
		name:    "hide desktop spatial audio",
		orig:    `R.createElement(IU,{id:"desktop-spatial-audio",settingsName:d.set_desktop_spatial_audio,settingsDesc:d.set_desktop_spatial_audio_desc,textStyle:{gap:4},rectStyle:Object.assign(Object.assign({},LU),{borderRadius:"0 0 0 0"}),switchStatus:U.desktopSpatialAudioEnabled,setSwitchStatus:function(V){N(["desktopSpatialAudioEnabled"],V)},onSwitchChange:function(V){}})`,
		patched: `/*pm:ui:sp*/!1`,
	},
	{
		name:    "sync audio spatial dirty check",
		orig:    `micDenoise:!0,desktopSpatialAudioEnabled:!0})&&(N=!0)`,
		patched: `micDenoise:!0,desktopSpatialAudioEnabled:!1})&&(N=!0)`,
	},
	{
		name:    "sync audio spatial default state",
		orig:    `micDenoise:!0,desktopSpatialAudioEnabled:!0},general:{`,
		patched: `micDenoise:!0,desktopSpatialAudioEnabled:!1},general:{`,
	},
	{
		name:    "sync audio spatial reset handler",
		orig:    `micDenoise:!0,desktopSpatialAudioEnabled:!0},Q(Z)`,
		patched: `micDenoise:!0,desktopSpatialAudioEnabled:!1},Q(Z)`,
	},
	{
		name:    "hide wireless connect confirm",
		orig:    `R.createElement(IU,{id:"confirm-wireless-connect",settingsName:Q.pcs_settings_wireless_confirm,settingsDesc:Q.pcs_settings_wireless_confirm_desc,rectStyle:Object.assign(Object.assign({},LU),{borderRadius:"0 0 0 0"}),switchStatus:Z.confirmWirelessConnect,setSwitchStatus:function(V){F(["confirmWirelessConnect"],V)},onSwitchChange:function(V){},disabled:!1})`,
		patched: `/*pm:ui:wifi*/!1`,
	},
	{
		name:    "hide auto keyboard/mouse remote control",
		orig:    `R.createElement(IU,{id:"auto-km-reverse-control",settingsName:Q.connect_auto_keyboard_mouse_reverse_control,settingsDesc:"darwin"===window.apis.platform()?Q.connect_auto_keyboard_mouse_reverse_control_desc_mac:Q.connect_auto_keyboard_mouse_reverse_control_desc_windows,rectStyle:Object.assign(Object.assign({},LU),{borderRadius:"0 0 0 0"}),switchStatus:Z.autoKmReverseControl,setSwitchStatus:function(V){F(["autoKmReverseControl"],V)},disabled:!1})`,
		patched: `/*pm:ui:km*/!1`,
	},
	{
		name:    "hide PICOXR developer mode",
		orig:    `R.createElement(KU,{id:"picoxr-devmode",settingsName:d.pcs_settings_developer_mode,settingsDesc:"",rectStyle:Object.assign(Object.assign({},LU),{borderRadius:8}),switchStatus:U.developerMode,setSwitchStatus:function(V){V?a(!0):N(["developerMode"],V)},onSwitchChange:function(V){},items:[{id:"picoxr-devmode-alpha",settingsName:d.psc_settings_alpha,settingsDesc:"",switchStatus:U.alpha,setSwitchStatus:function(V){N(["alpha"],V)}},{id:"picoxr-devmode-depth",settingsName:d.psc_settings_depth,settingsDesc:"",switchStatus:U.depth,setSwitchStatus:function(V){N(["depth"],V)}}]})`,
		patched: `/*pm:ui:dev*/!1`,
	},
}

type AsarPatcher struct {
	name          string
	path          string
	legacyVersion string
}

func NewAsarPatcher(name, path, legacyVersion string) *AsarPatcher {
	return &AsarPatcher{
		name:          name,
		path:          path,
		legacyVersion: legacyVersion,
	}
}

func (p *AsarPatcher) Name() string       { return p.name }
func (p *AsarPatcher) TargetPath() string { return p.path }

type asarIntegrity struct {
	Algorithm string   `json:"algorithm"`
	Hash      string   `json:"hash"`
	BlockSize int64    `json:"blockSize"`
	Blocks    []string `json:"blocks"`
}

type asarEntry struct {
	Offset    string         `json:"offset"`
	Size      int64          `json:"size"`
	Integrity *asarIntegrity `json:"integrity"`
}

type asarEntryView struct {
	entryJSONOff int
	entryJSON    []byte
	dataOffset   int64
	entryOffset  int64
	entry        asarEntry
	data         []byte
}

var (
	asarMainEntryPath     = []string{"index.js"}
	asarRendererEntryPath = []string{"pages", "app", "index.*.js"}
)

func (p *AsarPatcher) Status() StatusInfo {
	info := StatusInfo{
		Name:       p.name,
		TargetPath: p.path,
		HasBackup:  backup.HasBackup(p.path),
	}

	if err := ValidateLegacyVersion(p.legacyVersion); err != nil {
		info.State = StateUnknown
		info.Detail = err.Error()
		return info
	}

	idxView, uiView, err := loadAsarTargets(p.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			info.State = StateMissing
			return info
		}
		info.State = StateUnknown
		info.Detail = err.Error()
		return info
	}

	idxRes, err := evalIndexRules(idxView.data, p.legacyVersion, false)
	if err != nil {
		info.State = StateUnknown
		info.Detail = err.Error()
		return info
	}
	uiRes, err := evalStaticRules(uiView.data, asarRendererRules, false)
	if err != nil {
		info.State = StateUnknown
		info.Detail = err.Error()
		return info
	}

	totalRules := len(asarStaticRules) + 1 + len(asarRendererRules)
	patched := idxRes.patched + uiRes.patched
	unpatched := idxRes.unpatched + uiRes.unpatched
	hashOK := verifyIntegrity(idxView.entry.Integrity, idxView.data) &&
		verifyIntegrity(uiView.entry.Integrity, uiView.data)
	switch {
	case patched == totalRules && hashOK:
		info.State = StatePatched
		info.Detail = fmt.Sprintf("%d/%d rules, spoof=%s", patched, totalRules, p.legacyVersion)
	case unpatched == totalRules:
		info.State = StateUnpatched
		info.Detail = fmt.Sprintf("0/%d rules", totalRules)
	default:
		info.State = StatePartial
		switch {
		case !hashOK:
			info.Detail = fmt.Sprintf("%d/%d rules (header hash mismatch)", patched, totalRules)
		case idxRes.detail != "":
			info.Detail = fmt.Sprintf("%d/%d rules (%s)", patched, totalRules, idxRes.detail)
		default:
			info.Detail = fmt.Sprintf("%d/%d rules", patched, totalRules)
		}
	}
	return info
}

func (p *AsarPatcher) Apply() error {
	if err := ValidateLegacyVersion(p.legacyVersion); err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}

	idxView, uiView, err := loadAsarTargets(p.path)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}

	idxRes, err := evalIndexRules(idxView.data, p.legacyVersion, true)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}
	uiRes, err := evalStaticRules(uiView.data, asarRendererRules, true)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}

	var writes []backup.RangeWrite
	for _, item := range []struct {
		view *asarEntryView
		res  indexRuleResult
	}{
		{idxView, idxRes},
		{uiView, uiRes},
	} {
		hashOK := verifyIntegrity(item.view.entry.Integrity, item.res.updated)
		if !item.res.changed && hashOK {
			continue
		}
		updatedEntry, err := syncHeaderIntegrity(item.view.entryJSON, item.view.entry.Integrity, item.res.updated)
		if err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
		writes = append(writes, backup.RangeWrite{
			Offset: 16 + int64(item.view.entryJSONOff),
			Data:   updatedEntry,
		})
		if rw, ok := changedRangeWrite(item.view.dataOffset+item.view.entryOffset, item.view.data, item.res.updated); ok {
			writes = append(writes, rw)
		}
	}
	if len(writes) == 0 {
		return nil
	}

	if _, err := backup.EnsureBackup(p.path); err != nil {
		return err
	}
	return backup.WriteRanges(p.path, writes)
}

func changedRangeWrite(baseOff int64, orig, updated []byte) (backup.RangeWrite, bool) {
	lo := 0
	for lo < len(orig) && orig[lo] == updated[lo] {
		lo++
	}
	if lo == len(orig) {
		return backup.RangeWrite{}, false
	}
	hi := len(orig) - 1
	for hi > lo && orig[hi] == updated[hi] {
		hi--
	}
	return backup.RangeWrite{
		Offset: baseOff + int64(lo),
		Data:   updated[lo : hi+1],
	}, true
}

func (p *AsarPatcher) Restore() (bool, error) {
	return backup.Restore(p.path)
}

func loadAsarTargets(path string) (*asarEntryView, *asarEntryView, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("stat ASAR: %w", err)
	}
	fileSize := stat.Size()

	var hdr [16]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return nil, nil, fmt.Errorf("read ASAR header: %w", err)
	}
	pickle1Size := binary.LittleEndian.Uint32(hdr[0:4])
	headerSize := binary.LittleEndian.Uint32(hdr[4:8])
	jsonLen := binary.LittleEndian.Uint32(hdr[12:16])
	if pickle1Size != 4 || jsonLen == 0 || jsonLen > 64*1024*1024 || headerSize < jsonLen+8 || int64(16)+int64(jsonLen) > fileSize {
		return nil, nil, fmt.Errorf("invalid ASAR header framing")
	}

	rawHeader := make([]byte, jsonLen)
	if _, err := f.ReadAt(rawHeader, 16); err != nil {
		return nil, nil, fmt.Errorf("read ASAR header JSON: %w", err)
	}

	dataOffset := int64(8) + int64(headerSize)
	idxView, err := readAsarEntryView(f, fileSize, dataOffset, rawHeader, asarMainEntryPath)
	if err != nil {
		return nil, nil, err
	}
	uiView, err := readAsarEntryView(f, fileSize, dataOffset, rawHeader, asarRendererEntryPath)
	if err != nil {
		return nil, nil, err
	}
	return idxView, uiView, nil
}

func readAsarEntryView(f *os.File, fileSize, dataOffset int64, rawHeader []byte, parts []string) (*asarEntryView, error) {
	label := strings.Join(parts, "/")
	objStart, objEnd, entry, err := findAsarEntrySpan(rawHeader, parts)
	if err != nil {
		return nil, err
	}
	entryOff, err := strconv.ParseInt(entry.Offset, 10, 64)
	if err != nil || entryOff < 0 || entry.Size <= 0 || entryOff > fileSize-dataOffset || entry.Size > fileSize-dataOffset-entryOff {
		return nil, fmt.Errorf("invalid %s offset/size in ASAR", label)
	}

	data := make([]byte, entry.Size)
	if _, err := f.ReadAt(data, dataOffset+entryOff); err != nil {
		return nil, fmt.Errorf("read %s from ASAR: %w", label, err)
	}
	return &asarEntryView{
		entryJSONOff: objStart,
		entryJSON:    append([]byte(nil), rawHeader[objStart:objEnd]...),
		dataOffset:   dataOffset,
		entryOffset:  entryOff,
		entry:        entry,
		data:         data,
	}, nil
}

func matchAsarEntryName(name, pattern string) bool {
	if pattern == "index.*.js" {
		return strings.HasPrefix(name, "index.") && strings.HasSuffix(name, ".js") && len(name) > len("index..js")
	}
	return name == pattern
}

// Walk explicit files tree segments so unrelated node_modules entries are skipped.
func findAsarEntrySpan(rawHeader []byte, parts []string) (int, int, asarEntry, error) {
	label := strings.Join(parts, "/")
	dec := json.NewDecoder(bytes.NewReader(rawHeader))
	tok, err := dec.Token()
	if err != nil {
		return 0, 0, asarEntry{}, fmt.Errorf("parse ASAR header JSON: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return 0, 0, asarEntry{}, fmt.Errorf("invalid ASAR header root token")
	}

	for depth, part := range parts {
		if err := enterAsarFilesObject(dec); err != nil {
			return 0, 0, asarEntry{}, err
		}
		isLeaf := depth == len(parts)-1
		wildcard := strings.Contains(part, "*")
		found := false
		var objStart, objEnd int
		var entry asarEntry

		for dec.More() {
			eTok, err := dec.Token()
			if err != nil {
				return 0, 0, asarEntry{}, fmt.Errorf("parse ASAR header JSON: %w", err)
			}
			name, ok := eTok.(string)
			if !ok {
				return 0, 0, asarEntry{}, fmt.Errorf("invalid ASAR file key")
			}
			if !matchAsarEntryName(name, part) {
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return 0, 0, asarEntry{}, fmt.Errorf("parse ASAR header JSON: %w", err)
				}
				continue
			}
			if !isLeaf {
				dTok, err := dec.Token()
				if err != nil {
					return 0, 0, asarEntry{}, fmt.Errorf("parse ASAR header JSON: %w", err)
				}
				if d, ok := dTok.(json.Delim); !ok || d != '{' {
					return 0, 0, asarEntry{}, fmt.Errorf("expected directory object for %s", part)
				}
				found = true
				break
			}
			if found {
				return 0, 0, asarEntry{}, fmt.Errorf("multiple %s entries found in ASAR", label)
			}
			valStart := dec.InputOffset()
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return 0, 0, asarEntry{}, fmt.Errorf("parse ASAR header JSON: %w", err)
			}
			valEnd := dec.InputOffset()
			if valStart < 0 || valEnd > int64(len(rawHeader)) || valStart >= valEnd {
				return 0, 0, asarEntry{}, fmt.Errorf("%s header span out of bounds", label)
			}
			rel := bytes.Index(rawHeader[valStart:valEnd], raw)
			if rel < 0 {
				return 0, 0, asarEntry{}, fmt.Errorf("%s header object not found", label)
			}
			if err := json.Unmarshal(raw, &entry); err != nil {
				return 0, 0, asarEntry{}, fmt.Errorf("parse %s header entry: %w", label, err)
			}
			objStart = int(valStart) + rel
			objEnd = objStart + len(raw)
			found = true
			if !wildcard {
				return objStart, objEnd, entry, nil
			}
		}
		if !found {
			return 0, 0, asarEntry{}, fmt.Errorf("%s entry not found in ASAR", label)
		}
		if isLeaf {
			return objStart, objEnd, entry, nil
		}
	}
	return 0, 0, asarEntry{}, fmt.Errorf("%s entry not found in ASAR", label)
}

func enterAsarFilesObject(dec *json.Decoder) error {
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("parse ASAR header JSON: %w", err)
		}
		key, ok := kTok.(string)
		if !ok {
			return fmt.Errorf("invalid ASAR header key")
		}
		if key != "files" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return fmt.Errorf("parse ASAR header JSON: %w", err)
			}
			continue
		}
		fTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("parse ASAR header JSON: %w", err)
		}
		if d, ok := fTok.(json.Delim); !ok || d != '{' {
			return fmt.Errorf("invalid ASAR files object")
		}
		return nil
	}
	return fmt.Errorf("ASAR files object not found")
}

func padEqualBytes(replacement string, targetLen int) ([]byte, error) {
	if len(replacement) > targetLen {
		return nil, fmt.Errorf("replacement length %d exceeds original %d", len(replacement), targetLen)
	}
	out := make([]byte, targetLen)
	copy(out, replacement)
	for i := len(replacement); i < targetLen; i++ {
		out[i] = ' '
	}
	return out, nil
}

func formatVersionSlot(legacyVersion string) ([]byte, error) {
	return padEqualBytes(`"`+legacyVersion+`"`, len(asarVersionOrigExpr))
}

type indexRuleResult struct {
	patched   int
	unpatched int
	detail    string
	updated   []byte
	changed   bool
}

func isSpoofedVersionSlot(slot []byte) (string, bool) {
	if len(slot) != len(asarVersionOrigExpr) {
		return "", false
	}
	trimmed := strings.TrimRight(string(slot), " ")
	if len(trimmed) < 3 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return "", false
	}
	inner := trimmed[1 : len(trimmed)-1]
	if err := ValidateLegacyVersion(inner); err != nil {
		return "", false
	}
	return trimmed, true
}

func evalStaticRules(data []byte, rules []asarRule, mutate bool) (indexRuleResult, error) {
	var res indexRuleResult
	buf := data
	if mutate {
		buf = append([]byte(nil), data...)
		res.updated = buf
	}

	for _, r := range rules {
		origB := []byte(r.orig)
		patchB, err := padEqualBytes(r.patched, len(origB))
		if err != nil {
			return indexRuleResult{}, fmt.Errorf("rule %q: %w", r.name, err)
		}
		origCnt := bytes.Count(buf, origB)
		patchCnt := bytes.Count(buf, patchB)
		switch {
		case patchCnt == 1 && origCnt == 0:
			res.patched++
		case origCnt == 1 && patchCnt == 0:
			res.unpatched++
			if mutate {
				idx := bytes.Index(buf, origB)
				copy(buf[idx:idx+len(patchB)], patchB)
				res.changed = true
			}
		default:
			return indexRuleResult{}, fmt.Errorf("rule %q signature mismatch (orig=%d, patched=%d)", r.name, origCnt, patchCnt)
		}
	}
	return res, nil
}

func evalIndexRules(data []byte, legacyVersion string, mutate bool) (indexRuleResult, error) {
	res, err := evalStaticRules(data, asarStaticRules, mutate)
	if err != nil {
		return indexRuleResult{}, err
	}
	buf := data
	if mutate {
		buf = res.updated
	}

	slotOff, slot, err := locateVersionSlot(buf)
	if err != nil {
		return indexRuleResult{}, err
	}
	targetSlot, err := formatVersionSlot(legacyVersion)
	if err != nil {
		return indexRuleResult{}, err
	}
	switch {
	case bytes.Equal(slot, targetSlot):
		res.patched++
	case bytes.Equal(slot, []byte(asarVersionOrigExpr)):
		res.unpatched++
		if mutate {
			copy(buf[slotOff:slotOff+len(targetSlot)], targetSlot)
			res.changed = true
		}
	default:
		cur, ok := isSpoofedVersionSlot(slot)
		if !ok {
			return indexRuleResult{}, fmt.Errorf("unexpected InitializePICOConnectInfoEvent version slot %q", string(slot))
		}
		res.detail = fmt.Sprintf("spoof=%s, target=%q", cur, legacyVersion)
		if mutate {
			copy(buf[slotOff:slotOff+len(targetSlot)], targetSlot)
			res.changed = true
		}
	}
	return res, nil
}

func locateVersionSlot(data []byte) (int, []byte, error) {
	prefix := []byte(asarVersionCallPrefix)
	suffix := []byte(asarVersionCallSuffix)
	slotLen := len(asarVersionOrigExpr)

	idx := bytes.Index(data, prefix)
	if idx < 0 {
		return 0, nil, fmt.Errorf("InitializePICOConnectInfoEvent call site not found")
	}
	if bytes.Contains(data[idx+1:], prefix) {
		return 0, nil, fmt.Errorf("multiple InitializePICOConnectInfoEvent call sites found")
	}
	slotOff := idx + len(prefix)
	if slotOff+slotLen+len(suffix) > len(data) {
		return 0, nil, fmt.Errorf("InitializePICOConnectInfoEvent slot out of bounds")
	}
	if !bytes.Equal(data[slotOff+slotLen:slotOff+slotLen+len(suffix)], suffix) {
		return 0, nil, fmt.Errorf("InitializePICOConnectInfoEvent slot delimiter mismatch")
	}
	return slotOff, data[slotOff : slotOff+slotLen], nil
}

func computeIntegrity(data []byte, blockSize int64) (string, []string) {
	full := sha256.Sum256(data)
	fullHex := hex.EncodeToString(full[:])

	if blockSize <= 0 {
		return fullHex, []string{fullHex}
	}
	var blocks []string
	for off := int64(0); off < int64(len(data)); off += blockSize {
		end := off + blockSize
		if end > int64(len(data)) {
			end = int64(len(data))
		}
		sum := sha256.Sum256(data[off:end])
		blocks = append(blocks, hex.EncodeToString(sum[:]))
	}
	if len(blocks) == 0 {
		blocks = []string{fullHex}
	}
	return fullHex, blocks
}

func verifyIntegrity(integ *asarIntegrity, data []byte) bool {
	if integ == nil {
		return true
	}
	if !strings.EqualFold(integ.Algorithm, "SHA256") {
		return false
	}
	fullHex, blocks := computeIntegrity(data, integ.BlockSize)
	if !strings.EqualFold(integ.Hash, fullHex) || len(integ.Blocks) != len(blocks) {
		return false
	}
	for i := range blocks {
		if !strings.EqualFold(integ.Blocks[i], blocks[i]) {
			return false
		}
	}
	return true
}

// Rewrite 64-byte SHA-256 hex digests in place so ASAR header length stays fixed.
func syncHeaderIntegrity(rawEntry []byte, integ *asarIntegrity, indexBytes []byte) ([]byte, error) {
	out := append([]byte(nil), rawEntry...)
	if integ == nil {
		return out, nil
	}
	if !strings.EqualFold(integ.Algorithm, "SHA256") {
		return nil, fmt.Errorf("unsupported ASAR integrity algorithm %q", integ.Algorithm)
	}

	newHash, newBlocks := computeIntegrity(indexBytes, integ.BlockSize)
	if len(integ.Hash) != 64 || len(integ.Blocks) != len(newBlocks) {
		return nil, fmt.Errorf("unexpected ASAR integrity metadata layout")
	}

	hashKey := bytes.Index(out, []byte(`"hash"`))
	if hashKey < 0 {
		return nil, fmt.Errorf("index.js integrity hash key not found")
	}
	oldQuotedHash := []byte(`"` + integ.Hash + `"`)
	hashRel := bytes.Index(out[hashKey+6:], oldQuotedHash)
	if hashRel < 0 {
		return nil, fmt.Errorf("index.js integrity hash not found in header")
	}
	copy(out[hashKey+6+hashRel+1:hashKey+6+hashRel+65], newHash)

	blocksKey := bytes.Index(out, []byte(`"blocks"`))
	if blocksKey < 0 {
		return nil, fmt.Errorf("index.js integrity blocks key not found")
	}
	cursor := blocksKey + 8
	for i, oldBlk := range integ.Blocks {
		if len(oldBlk) != 64 {
			return nil, fmt.Errorf("invalid block hash length at index %d", i)
		}
		rel := bytes.Index(out[cursor:], []byte(`"`+oldBlk+`"`))
		if rel < 0 {
			return nil, fmt.Errorf("index.js block hash %d not found in header", i)
		}
		copy(out[cursor+rel+1:cursor+rel+65], newBlocks[i])
		cursor += rel + 66
	}

	var check asarEntry
	if err := json.Unmarshal(out, &check); err != nil {
		return nil, fmt.Errorf("updated ASAR header failed JSON validation: %w", err)
	}
	if !verifyIntegrity(check.Integrity, indexBytes) {
		return nil, fmt.Errorf("updated ASAR header integrity check failed")
	}
	return out, nil
}
