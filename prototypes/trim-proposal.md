# Twin trim proposal — glance-stage (uid 502) memory/CPU reduction

Read-only investigation of the hidden background GUI session for user
`glance-stage` on the Mac (macOS 27.2.1, build 26B131, sample date
2026-12-12). Every finding below was obtained through
`job.py --mode readonly` only (53 job submissions, of which 3 were refused
by the guard and are listed under "Needs lead"). Nothing was changed on the
Mac. This file is the only deliverable; a lead agent decides what to apply.

Conventions used in the tables:

- RSS is from `ps` on the twin (KB/1024 = MB). Where the two samples differ
  materially (only `mediaanalysisd`), the later sample is used and flagged.
  Group sums were computed on the Mac with `ps | awk` over the
  glance-stage rows only, so groups are disjoint unless noted.
- CPU is `ps %cpu` at the sample instant; macOS decays this quickly, so it
  is indicative only (see baseline).
- Rows are per launchd label for large agents. Smaller same-purpose agents
  are grouped in one row with every label named; the disable/bootout
  commands enumerate each label.
- Standard launchd off/on pair for a label `L` in domain `gui/502`:
  off = `launchctl disable gui/502/L` then `launchctl bootout gui/502/L`;
  undo = `launchctl enable gui/502/L` then
  `launchctl kickstart -k gui/502/L` (or simply re-login the twin).
  Labels in the `user/502` (background) domain use `user/502/` instead.
  ⚠SIP marks root-owned Apple system plists in `/System/Library/LaunchAgents`:
  if `bootout` is refused for such an agent, `disable` alone still persists
  across re-login (the per-user disabled-overrides store; the twin currently
  has overrides for `com.apple.Siri.agent`, `com.apple.FolderActionsDispatcher`,
  `com.apple.appleseed.seedusaged.postinstall`, `com.apple.ScriptMenuApp`,
  all disabled, and `com.ea.app.backgroundAgent` enabled — verified with
  `launchctl print-disabled gui/502` and `user/502`).

## 1. Baseline

Session state at sampling: the twin GUI session had been up only ~15 min
(core agents `etime` ≈ 15 min, Finder/Dock/Siri AI ≈ 10 min), i.e. this is
close to a fresh-login footprint, before idle decay. `launchctl print gui/502`
reported `service count = 455`, `active service count = 196`;
`user/502` (background domain) `service count = 72`, active 26.
Only one `application.*` GUI service is registered: Terminal.
The only user LaunchAgent in `~/Library/LaunchAgents` is the twin's own
`dev.glance.lab.twin-runner` (KEEP, see below).

| sample | time (WIB) | processes (glance-stage) | total RSS | summed %CPU |
|---|---|---|---|---|
| 1 | ≈18:13 | 382 | 5,194 MB | 100.90 |
| 2 | 18:15:49 | 382 | 5,133 MB | 0.10 |

Counts include ~6 transient processes of the measurement job itself
(`/bin/sh`, `timeout`, `ps`, `awk`, `sort`, `head`). The sample1→2 RSS drop
(−61 MB) is almost entirely `mediaanalysisd` shrinking after a photo-analysis
burst (its prefs show a preheat run the same day); the sample1 CPU sum is
98.2 of the 100.9 from that single process, which was 0.0 by sample 2.
Steady-state idle CPU of the session is therefore already ≈0; the problem
is resident footprint, not steady CPU — plus this recurring analysis burst.

Top 25 by RSS, sample 1 (sample 2 differs only as noted):

| # | RSS MB | %CPU (s1) | process (comm basename) |
|---|---|---|---|
| 1 | 174.6 (s2: 107.9) | 98.2 | mediaanalysisd |
| 2 | 163.0 | 0.0 | Siri AI (`com.apple.campo`) |
| 3 | 140.8 | 0.0 | Terminal |
| 4 | 77.8 | 0.0 | Finder |
| 5 | 77.4 | 0.0 | corespotlightd |
| 6 | 75.4 | 0.0 | iconservicesagent |
| 7 | 67.7 | 0.0 | StocksWidget |
| 8 | 62.6 | 0.0 | NotificationCenter |
| 9 | 62.3 | 0.0 | TextThumbnailExtension |
| 10 | 58.2 | 0.0 | WeatherWidget |
| 11 | 54.9 | 0.0 | HomeEnergyWidgetsExtension |
| 12 | 52.7 | 0.0 | PodcastsWidget |
| 13 | 48.4 | 0.0 | sharingd |
| 14 | 48.4 | 0.0 | Dock |
| 15 | 48.3 | 0.0 | HomeWidget |
| 16 | 47.8 | 0.0 | JournalWidgetsSecure |
| 17 | 45.7 | 0.0 | loginwindow |
| 18 | 45.2 | 0.0 | ControlCenter |
| 19 | 43.5 | 0.0 | ScreenTimeWidgetExtension |
| 20 | 42.6 | 0.0 | hybridsearchd |
| 21 | 42.1 | 0.0 | JournalWidgets |
| 22 | 38.5 | 0.0 | FindMyWidgetItems |
| 23 | 37.6 | 0.0 | BatteriesAvocadoWidgetExtension |
| 24 | 36.1 | 0.0 | MTLCompilerService (1 of 6) |
| 25 | 36.0 | 0.0 | FindMyWidgetPeople |

Top-25 sum ≈ 1,628 MB. Grouped totals worth noting (on-Mac awk sums):
widgets (name contains "Widget") 27 procs / 792 MB; Intents appexes
36 procs / 300 MB excluding widget-named ones (40 / 361 MB including them);
ExtensionKit/XPCServices 129 procs / 1,126 MB (overlaps both);
`MTLCompilerService` 6 / 120 MB; `SetStoreUpdateService` 22 / 107 MB;
`com.apple.audio.SandboxHelper` 14 / 93 MB. No third-party process
(Zoom/Google/Microsoft/Tailscale/Docker/Whisky/Ghostty/Cron/Helium/EA/AlDente)
was running under glance-stage in either sample; Dock persistent-apps are
the default Apple set plus Terminal (verified via `defaults read com.apple.dock`).

## 2. Proposal

### DISABLE (26 rows)

| item (label or setting) | type | source path | RSS MB | CPU | what it does | verdict | reason | exact command (as glance-stage) | undo |
|---|---|---|---|---|---|---|---|---|---|
| com.apple.mediaanalysisd | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.mediaanalysisd.plist (RunAtLoad=false, MachServices → on-demand) | 107.9 (s2; 174.6 at s1 burst) | 98.2 s1 / 0.0 s2 | Photos/media scene+face analysis preheat | DISABLE | Biggest CPU burst in session; twin has no photo workload Glance needs; on-demand so disable prevents respawn | `launchctl disable gui/502/com.apple.mediaanalysisd` + `launchctl bootout gui/502/com.apple.mediaanalysisd` | `launchctl enable gui/502/com.apple.mediaanalysisd` |
| com.apple.campo ("Siri AI" app) | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.campo.plist (RunAtLoad=true, KeepAlive dict) | 162.5 | 0.0 | New Siri AI app agent | DISABLE | 2nd-largest process; legacy `com.apple.Siri.agent` already disabled in overrides, campo is the live replacement; no Glance test needs Siri | `launchctl disable gui/502/com.apple.campo` + `launchctl bootout gui/502/com.apple.campo` (also turn Siri off in Settings > Apple Intelligence & Siri) | `launchctl enable gui/502/com.apple.campo` |
| Terminal (application.com.apple.Terminal.1152921500311915999.1152921500311916004) | auto-launched app | /System/Applications/Utilities/Terminal.app (not a launchd agent) | 140.8 (+login/-zsh children ≈4 MB) | 0.0 | Interactive shell window open in twin | DISABLE (verify first) | Only GUI app in session; twin-runner is a separate launchd job logging to ~/Library/Logs/glance-lab-runner.log and does not need Terminal; likely left by setup. Verify no human uses it as fallback console, and remove as Login Item if present | `osascript -e 'tell application "Terminal" to quit'` | Relaunch Terminal |
| All desktop/Notification widgets except Batteries (27 widget processes minus BatteriesAvocadoWidgetExtension) | widgets / appexes | /System/Applications/*/PlugIns/*Widget*.appex, /System/Library/ExtensionKit/Extensions/*Widget* (hosted by chronod/NotificationCenter) | 754.8 (26 procs) | 0.0 | Stocks 67.7, Weather 58.2, HomeEnergy 54.9, Podcasts 52.7, Home 48.3, Journal×2 89.9, ScreenTime 43.5, FindMy×2 74.5, Clock 36.0, Calendar 26.2, VoiceMemos×2 46.8, PhotosRelive 18.2, Notes 15.8, Reminders 15.3, People 14.9, Tips 10.2, others ≈65 | DISABLE | Largest single saving (~15% of session RSS); widgets are display-only, NotificationCenter process itself stays (KEEP floor) | GUI in twin: Notification Center > Edit Widgets > remove all except Batteries; then `launchctl kickstart -k gui/502/com.apple.chronod`. No defaults key verified (chronod/NC containers returned "Operation not permitted") — do not edit chronod's store by hand | Re-add widgets in Edit Widgets |
| Spotlight indexing: com.apple.corespotlightd (gui), com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9 (gui), com.apple.metadata.mdbulkimport (user/502), com.apple.spotlightknowledged.updater (gui) | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.corespotlightd.plist (MachServices, on-demand), managedcorespotlightd/mdbulkimport plists in same dir | 114.2 (4 procs) | 0.0 | Per-user CoreSpotlight indexing + bulk import | DISABLE | Twin home barely changes; Glance tests do not need search indexing; two transient mdworker_shared (≈42 MB) should also stop being spawned once indexing is off (not counted) | `launchctl disable gui/502/com.apple.corespotlightd`; `launchctl disable gui/502/com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9`; `launchctl disable user/502/com.apple.metadata.mdbulkimport`; `launchctl disable gui/502/com.apple.spotlightknowledged.updater`; bootout each; plus Settings > Siri & Spotlight > Spotlight Privacy: add the twin home folder (mdutil was refused for this investigation) | `launchctl enable` each label |
| com.apple.sharingd | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.sharingd.plist (KeepAlive+RunAtLoad) | 48.4 | 0.0 | AirDrop/Handoff/Instant Hotspot/continuity sharing | DISABLE | No second device in tests; local Finder drag-and-drop (Shelf) and pboard paste are separate services — retest Shelf drag + copy/paste immediately after | `launchctl disable gui/502/com.apple.sharingd` + `launchctl bootout gui/502/com.apple.sharingd` | `launchctl enable gui/502/com.apple.sharingd` |
| com.apple.rapportd | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.rapportd-user.plist | 13.2 | 0.0 | Continuity (Handoff, Universal Clipboard, Auto Unlock peer sync) | DISABLE | Same rationale as sharingd; no peer device | `launchctl disable gui/502/com.apple.rapportd` + `launchctl bootout gui/502/com.apple.rapportd` | `launchctl enable gui/502/com.apple.rapportd` |
| com.apple.coreservices.useractivityd | launchd agent ⚠SIP | /System/Library/LaunchAgents (label as in launchctl list) | 3.6 | 0.0 | Handoff user-activity advertisement | DISABLE | Handoff half of sharing stack | `launchctl disable gui/502/com.apple.coreservices.useractivityd` + `launchctl bootout gui/502/com.apple.coreservices.useractivityd` | `launchctl enable gui/502/com.apple.coreservices.useractivityd` |
| com.apple.ensemble (UniversalControl.app) | launchd agent ⚠SIP | /System/Library/CoreServices/UniversalControl.app via gui agent (pid matched in launchctl print services) | 9.2 | 0.0 | Universal Control (keyboard/mouse across Macs) | DISABLE | Single-machine test twin | `launchctl disable gui/502/com.apple.ensemble` + `launchctl bootout gui/502/com.apple.ensemble` | `launchctl enable gui/502/com.apple.ensemble` |
| iCloud/account agents: com.apple.amsengagementd 22.7, com.apple.cloudd 22.5, com.apple.icloud.searchpartyuseragent 18.1, com.apple.amsaccountsd 12.4, com.apple.findmy.findmylocateagent 9.0, com.apple.itunescloudd 8.6, com.apple.icloud.findmydeviced.findmydevice-user-agent 7.7, AppleAccountIntents_macOS appex 7.6, com.apple.familycircled 7.5, com.apple.appleaccountd 6.6, com.apple.bird 6.2, com.apple.akd 5.9, com.apple.cloudphotod 2.1, com.apple.cksharingmanagementd 0.8 | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.*.plist (each verified running in launchctl list; big four print-verified) | 137.7 (14 procs) | 0.0 | CloudKit/iCloud Drive, Find My, FamilyCircle, media-service accounts, Cloud Photos | DISABLE | Account has no Apple ID: no MobileMeAccounts plist/domain exists for this user (verified: domain not found, absent from ~/Library/Preferences listing); all idle | For each label: `launchctl disable gui/502/<label>` + `launchctl bootout gui/502/<label>` | `launchctl enable gui/502/<label>` each |
| HomeKit/Home agents: com.apple.homed 25.6, com.apple.homeenergyd 31.6, com.apple.homeeventsd 3.6 (approx. split from grouped 61.1) | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.homed.plist, com.apple.homeenergyd.plist (print-verified, on-demand) | 61.1 (3) | 0.0 | Home hub + Home Energy daemon | DISABLE | No home/hub in twin; related widgets already in widget row | disable+bootout each of com.apple.homed, com.apple.homeenergyd, com.apple.homeeventsd in gui/502 | enable each |
| Screen Time / Classroom agents: com.apple.ScreenTimeAgent, com.apple.ScreenTimeSettingsAgent, com.apple.ManagedSettingsAgent, com.apple.studentd, com.apple.FamilyControlsAgent | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.ScreenTimeAgent.plist etc. (ScreenTimeAgent print-verified) | 41.7 (5) | 0.0 | Screen Time, managed settings, Classroom student | DISABLE | Test twin needs no usage limits/reporting | disable+bootout each in gui/502 (also turn Screen Time off in Settings; its prefs container is not readable — needs lead/GUI) | enable each |
| Ads/tips: com.apple.tipsd 6.4, com.apple.ap.promotedcontentd 8.0, com.apple.ap.adprivacyd 8.7 | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.tipsd.plist etc. (print-verified) | 23.2 (3) | 0.0 | Tips + promoted/ad content | DISABLE | Advertising/tips daemons in a test twin; removing them also removes a source of stray notifications | disable+bootout each in gui/502 | enable each |
| Game: com.apple.GamePolicyAgent 26.0, com.apple.GameController.gamecontrolleragentd 4.8, GameCenterSettingsSearchExtension 7.1 | launchd agents + appex ⚠SIP | /System/Library/LaunchAgents/com.apple.GamePolicyAgent.plist (print-verified) | 37.9 (3) | 0.0 | Game policy / Game Center | DISABLE | No games/Game Center account in twin | disable+bootout com.apple.GamePolicyAgent and com.apple.GameController.gamecontrolleragentd in gui/502 (search appex is on-demand, will idle-exit) | enable each |
| Siri Suggestions/search suggestion engines: com.apple.suggestd 24.3, com.apple.hybridsearchd 42.6 | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.suggestd.plist, com.apple.hybridsearchd.plist (print-verified, on-demand) | 66.9 (2) | 0.0 | Siri Suggestions + hybrid (web/local) search suggestions | DISABLE | Suggestion engines for Mail/Messages/Spotlight; no accounts/content in twin | disable+bootout each in gui/502 | enable each |
| Siri core: com.apple.siriinferenced 32.4, com.apple.siriknowledged 21.8, com.apple.assistantd 17.7, com.apple.siriactionsd 17.9, com.apple.assistant_cdmd 5.7 | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.siriinferenced.plist etc. (first three + siriactionsd print-verified, on-demand) | 95.6 (5) | 0.0 | Siri inference/knowledge, assistant service, shortcuts actions | DISABLE | With campo off, the Siri brain has no consumer in twin; Glance does not use Siri | disable+bootout each in gui/502 (repeat each label) | enable each |
| Apple Intelligence / proactive / biome: com.apple.BiomeAgent 16.3, com.apple.ContextStoreAgent 10.9, com.apple.duetexpertd 21.7, com.apple.knowledge-agent 13.0, com.apple.intelligencecontextd 20.2, com.apple.intelligenceflowd 11.1, com.apple.knowledgeconstructiond 6.1, com.apple.intelligencetasksd 1.1, com.apple.generativeexperiencesd 20.6, com.apple.visualintelligenced 1.4 | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.BiomeAgent.plist etc. (BiomeAgent, ContextStoreAgent, duetexpertd, intelligence*, generativeexperiencesd, knowledge-agent, visualintelligenced print-verified) | 122.3 (10) | 0.0 | Biome streams, context store, on-device intelligence/knowledge construction, generative experiences | DISABLE (test after) | No Siri/Writing-Tools/Image-Playground use in Glance tests; broadest-unknown group, so apply late and retest notifications/AX/Focus behaviour after | disable+bootout each in gui/502 (repeat each label) | enable each |
| Personal-data agents (no contacts): com.apple.calaccessd, com.apple.remindd, com.apple.dataaccess.dataaccessd, com.apple.email.maild (label as listed), com.apple.parsecd, com.apple.proactived, com.apple.sociallayerd | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.calaccessd.plist, com.apple.remindd.plist, com.apple.dataaccess.dataaccessd.plist, com.apple.proactived.plist, com.apple.sociallayerd.plist (print-verified) | 68.8 (7) | 0.0 | Calendar/Reminders/Mail-store access, ParseCD, proactive/social layer | DISABLE | No mail/calendar accounts (iCloud off); contactsd deliberately excluded (see UNSURE) | disable+bootout each in gui/502 (repeat each label) | enable each |
| Photos agents: com.apple.photoanalysisd 12.0, com.apple.photolibraryd 11.0 | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.photoanalysisd.plist (print-verified) | 23.0 (2) | 0.0 | Photo library analysis | DISABLE | Companion to mediaanalysisd; no photo workload | disable+bootout each in gui/502 | enable each |
| com.apple.SoftwareUpdateNotificationManager | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.SoftwareUpdateNotificationManager.plist (print-verified) | 20.4 | 0.0 | Software-update notification UI agent | DISABLE | Update prompts in a pinned test twin are noise (system softwareupdate itself untouched) | `launchctl disable gui/502/com.apple.SoftwareUpdateNotificationManager` + `launchctl bootout gui/502/com.apple.SoftwareUpdateNotificationManager` | `launchctl enable gui/502/com.apple.SoftwareUpdateNotificationManager` |
| com.apple.linkd | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.linkd.plist (print-verified) | 23.5 | 0.0 | Legacy social/account link daemon | DISABLE | No social accounts; idle | `launchctl disable gui/502/com.apple.linkd` + `launchctl bootout gui/502/com.apple.linkd` | `launchctl enable gui/502/com.apple.linkd` |
| com.apple.weatherd | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.weatherd.plist (print-verified) | 5.3 | 0.0 | Weather daemon (feeds Weather widget) | DISABLE | Widget removed; no Weather app use | `launchctl disable gui/502/com.apple.weatherd` + `launchctl bootout gui/502/com.apple.weatherd` | `launchctl enable gui/502/com.apple.weatherd` |
| com.apple.Maps.mapssyncd | launchd agent ⚠SIP | /System/Library/LaunchAgents (label as in launchctl list) | 6.5 | 0.0 | Maps sync | DISABLE | No Maps/iCloud account use | `launchctl disable gui/502/com.apple.Maps.mapssyncd` + `launchctl bootout gui/502/com.apple.Maps.mapssyncd` | `launchctl enable gui/502/com.apple.Maps.mapssyncd` |
| us.zoom.updater + us.zoom.updater.login.check | third-party launchd agents | /Library/LaunchAgents/us.zoom.updater.plist (StartInterval 3600, RunAtLoad=false), us.zoom.updater.login.check.plist (RunAtLoad=true) — plutil-verified | 0 (not running in either sample) | 0.0 | Zoom hourly/login updater | DISABLE | Prevents periodic spawn in twin; Zoom app itself has no process in twin | `launchctl disable gui/502/us.zoom.updater` + `launchctl disable gui/502/us.zoom.updater.login.check` (nothing to bootout now) | `launchctl enable gui/502/us.zoom.updater`; `launchctl enable gui/502/us.zoom.updater.login.check` |
| Notification delivery (all apps) | setting | Settings > Notifications (store in protected UserNotifications container; domain com.apple.notificationcenterui not found) | 0 claimed | 0.0 | Banner/sound/lock-screen delivery | DISABLE (delivery only) | Floor allows turning off delivery but not killing NotificationCenter; stops banner noise in screenshots/tests | GUI: Settings > Notifications > for each app set None, or enable a Focus/Do Not Disturb profile with notifications withheld | Re-enable per-app delivery in Settings |
| Aerial/dynamic wallpaper → static wallpaper | setting | com.apple.wallpaper.aerial prefs (scheduledUpdateDate 2026-12-13, so aerials active); WallpaperAgent itself KEEP | 0 claimed (provider extensions are UNSURE row) | 0.0 | Rotating/aerial desktop picture | DISABLE (aerials only) | A static picture keeps a realistic desktop with no downloads/rotation | GUI: Settings > Wallpaper > choose a static image, turn off aerials/shuffle (no verified defaults key — do not invent one) | Re-enable aerials in Settings |

### KEEP (22 rows — KEEP floor and its direct dependencies)

| item | type | source path | RSS MB | CPU | what it does | verdict | reason | exact command | undo |
|---|---|---|---|---|---|---|---|---|---|
| com.apple.Finder | launchd agent (app) | /System/Library/LaunchAgents/com.apple.Finder.plist (print-verified) | 77.8 | 0.0 | Finder | KEEP | Drag-and-drop source for Glance Shelf (floor) | — | — |
| com.apple.Dock.agent + com.apple.dock.extra | launchd agent + XPC | /System/Library/LaunchAgents/com.apple.Dock.plist (print-verified) | 78.0 (48.4+29.6) | 0.0 | Dock, Spaces/Mission Control, dock extras | KEEP | Floor: Dock activation/Spaces/Mission Control | — | — |
| loginwindow | session agent | /System/Library/CoreServices/loginwindow.app | 45.7 | 0.0 | Session owner (creator of gui/502) | KEEP | Required for the GUI session to exist | — | — |
| com.apple.controlcenter | launchd agent (app) | /System/Library/LaunchAgents/com.apple.controlcenter.plist (print-verified) | 45.2 | 0.0 | Control Center / menu bar | KEEP | Floor: ControlCenter + menu bar | — | — |
| com.apple.MenuBarAgent + com.apple.SystemUIServer.agent | launchd agents | /System/Library/LaunchAgents (labels as in launchctl list) | 57.9 (28.5+29.4) | 0.0 | Menu-bar extras / system UI server | KEEP | Floor: SystemUIServer + menu bar | — | — |
| com.apple.WindowManager.agent | launchd agent | /System/Library/LaunchAgents (label as listed) | 15.6 | 0.0 | WindowManager (Stage Manager/tiling) | KEEP | Floor: WindowManager | — | — |
| com.apple.notificationcenterui.agent (NotificationCenter process) | launchd agent (KeepAlive) | /System/Library/LaunchAgents/com.apple.notificationcenterui.plist (print-verified, keepalive) | 62.0 | 0.0 | Notification Center UI | KEEP | Floor: process stays; only widgets/delivery are proposed off | — | — |
| com.apple.TextInputMenuAgent + com.apple.TextInputSwitcher | launchd agents | /System/Library/LaunchAgents (TextInputMenuAgent print-listed) | 59.2 (32.9+26.3) | 0.0 | Input-method menu/switcher | KEEP | Floor: TextInputMenuAgent/input methods | — | — |
| com.apple.pboard | launchd agent | /System/Library/LaunchAgents/com.apple.pboard.plist (print-verified) | 2.7 | 0.0 | Pasteboard server | KEEP | Floor: pboard; local copy/paste incl. Shelf | — | — |
| Accessibility stack: com.apple.universalaccessd (KeepAlive+RunAtLoad) 9.1, com.apple.AccessibilityUIServer 27.8, com.apple.AccessibilityVisualsAgent 27.4 | launchd agents | /System/Library/LaunchAgents/com.apple.universalaccessd.plist etc. (universalaccessd print-verified) | 64.3 (3) | 0.0 | universalaccessd, AX UI server, AX visuals | KEEP | Floor: universalaccessd + AX stack (Glance is an AX app) | — | — |
| com.apple.tccd | launchd agent | /System/Library/LaunchAgents/com.apple.tccd.plist (print-verified) | 15.3 | 0.0 | Privacy prompts (TCC) | KEEP | Floor: tccd | — | — |
| Security stack in user/502: com.apple.secd 9.4, com.apple.trustd.agent 13.9, com.apple.lsd 15.1, com.apple.pluginkit.pkd 17.4 | launchd agents (user domain) | /System/Library/LaunchAgents/com.apple.secd.plist, com.apple.lsd.plist, com.apple.trustd.agent.plist (print-verified in user/502) | 55.8 (4) | 0.0 | Keychain/security, trust, LaunchServices, plugin kit | KEEP | Floor: secd/securityd/trustd/keychain + lsd/LaunchServices | — | — |
| com.apple.coreservices.uiagent (CoreServicesUIAgent) | launchd agent | /System/Library/LaunchAgents (label as listed) | 20.7 | 0.0 | CoreServices UI (auth/open panels) | KEEP | Floor: coreservicesuiagent | — | — |
| com.apple.fontd + com.apple.FontWorker (fontworker) | launchd/XPC agents | /System/Library/LaunchAgents/com.apple.FontWorker.plist (print-verified) | 21.0 (6.4+14.6) | 0.0 | Font daemon/worker | KEEP | Floor: fontd | — | — |
| com.apple.UserEventAgent-Aqua | launchd agent | /System/Library/LaunchAgents (label as listed) | 13.8 | 0.0 | User event agent (session events) | KEEP | Floor: UserEventAgent | — | — |
| dev.glance.lab.twin-runner | launchd agent (user's own) | ~/Library/LaunchAgents/dev.glance.lab.twin-runner.plist (plutil-verified: /bin/sh runner.sh, WatchPaths jobs dir) | ~2 (transient, pid varies) | ~0 | The twin job runner used for this investigation | KEEP | Floor: twin's own job runner; also the safe way to apply/test trims | — | — |
| com.apple.mediaremoteagent (+ system mediaremoted outside user) | launchd agent | /System/Library/LaunchAgents (label as listed; mediaremoted is a root daemon, not counted in twin RSS) | 1.5 | 0.0 | MediaRemote user agent → Now Playing | KEEP | Floor: Now Playing/MediaRemote (Glance shows music) | — | — |
| CoreAudio user agent: audioaccessoryd | launchd agent | /System/Library/LaunchAgents (label as listed) | 13.8 | 0.0 | Audio accessory user agent | KEEP | Floor: CoreAudio user agents (the 14 SandboxHelper XPCs are UNSURE, on-demand) | — | — |
| com.apple.cfprefsd (user agent) | launchd agent (user domain) | /System/Library/LaunchAgents/com.apple.cfprefsd.xpc.agent.plist (label as listed) | 4.7 | 0.0 | Preferences daemon (user) | KEEP | Floor: cfprefsd | — | — |
| com.apple.distnoted.xpc.agent (user) | launchd agent (user domain) | /System/Library/LaunchAgents (label as listed) | 2.6 | 0.0 | Distributed notifications (user) | KEEP | Floor: distnoted | — | — |
| BatteriesAvocadoWidgetExtension | widget / appex | /System/Library/CoreServices/Batteries.app/Contents/PlugIns/BatteriesAvocadoWidgetExtension.appex | 37.6 | 0.0 | Batteries widget | KEEP | Battery UI is floor-adjacent (Glance shows battery alerts); excluded from widget saving out of caution — lead may revisit, expected +37.6 MB if later removed | — | — |
| com.apple.wallpaper.agent (WallpaperAgent) | launchd agent (app) | /System/Library/LaunchAgents/com.apple.wallpaper.plist (print-verified) | 22.0 | 0.0 | Desktop wallpaper agent | KEEP | Needed to show even a static wallpaper; only aerials/shuffle proposed off | — | — |

Also KEEP by construction (not glance-stage-owned, hence not in RSS):
WindowServer session process, loginwindow's system components, root
`mediaremoted`, and the event-tap/HID stack — none are proposed anywhere
above. Password/AutoFill-adjacent agents (`secd` above, plus
`com.apple.Safari.PasswordBreachAgent` ≈25 MB observed running) are
treated as KEEP under the security row's rationale and were not given a
DISABLE row; AutoFill behaviour is explicitly tested by Glance.

### UNSURE (18 rows — do not count in savings)

| item | type | source path | RSS MB | CPU | what it does | verdict | reason | exact command | undo |
|---|---|---|---|---|---|---|---|---|---|
| com.apple.iconservices.iconservicesagent | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.iconservices.iconservicesagent.plist (MachServices, RunAtLoad=false) | 72.5 | 0.0 | Icon cache service for Finder/Dock | UNSURE | On-demand Mach service; bootout likely just respawns when Finder/Dock ask, and icon realism may suffer. Try only as a measured experiment | (experiment only) `launchctl bootout gui/502/com.apple.iconservices.iconservicesagent` | re-login / Finder icon request respawns; `launchctl kickstart -k gui/502/com.apple.iconservices.iconservicesagent` |
| com.apple.chronod | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.chronod.plist (print-verified) | 31.1 | 0.0 | Widget timelines / Live Activities feed | UNSURE | After widget removal it should shrink on its own; disabling it outright may affect Live Activities the lead hasn't cleared | (only if still large after widget removal) disable+bootout gui/502/com.apple.chronod | `launchctl enable gui/502/com.apple.chronod` |
| com.apple.usernoted | launchd agent | /System/Library/LaunchAgents (label as listed) | 32.5 | 0.0 | Legacy user-notification delivery daemon | UNSURE | May be the delivery path behind Glance's own battery/alert banners; test Glance notifications with delivery (setting row) off first, process may then be removable | (test only) disable+bootout gui/502/com.apple.usernoted | `launchctl enable gui/502/com.apple.usernoted` |
| com.apple.contactsd 32.4 + com.apple.contacts.donation-agent 5.5 | launchd agents ⚠SIP | /System/Library/LaunchAgents/com.apple.contacts.donation-agent.plist (print-verified) | 37.9 (2) | 0.0 | Contacts daemon + donation agent | UNSURE | Contacts framework plausibly feeds AutoFill/personal-data behaviour Glance tests; excluded from personal-data DISABLE row | (test only) disable+bootout each in gui/502 | enable each |
| Non-widget Intents appexes (36 procs: mostly *SettingsIntents/*AppIntentsExtension + WeatherIntents 23.6, Notes/Calendar/Reminders intents) | appexes (ExtensionKit) | /System/Library/ExtensionKit/Extensions/*Intents*.appex, app PlugIns (pluginkit -m verified registration) | 300.0 | 0.0 | AppIntents/Settings-search intent providers spawned in a burst at login | UNSURE | No supported per-appex disable; likely spawned by Settings search indexing/Siri stack — may partly vanish after Spotlight/Siri trims. Recount after those batches before considering anything stronger | none proposed | n/a |
| Speech synthesizers + com.apple.sirittsd: MacinTalkAUSP, SiriAUSP, MauiAUSP, KonaSynthesizer, WardaSynthesizer appexes | appexes + agent | /System/iOSSupport/.../ExtensionKit/Extensions/*AUSP.appex, MacinTalk.framework PlugIns | 117.3 (6) | 0.0 | VoiceOver/Siri speech voices | UNSURE | Accessibility spoken content may legitimately need a voice; only revisit if AX speech is proven unused in Glance tests | none proposed | n/a |
| MTLCompilerService ×6 | XPC service (on-demand) | /System/Library/Frameworks/Metal.framework/.../MTLCompilerService.xpc | 120.1 | 0.0 | Metal shader compiler for client apps | UNSURE | Spawned per Metal client (wallpaper/WindowServer/ControlCenter…); no launchd label to disable in gui/502 list | none proposed | n/a |
| SetStoreUpdateService ×22 | XPC service (on-demand) | /System/Library/PrivateFrameworks/CascadeSets.framework/.../SetStoreUpdateService.xpc | 107.2 | 0.0 | CascadeSets store updates, one per client | UNSURE | Count should fall as client agents (suggestd/Chrono/etc.) are disabled; not directly disableable | none proposed | n/a |
| com.apple.audio.SandboxHelper ×14 | XPC service (on-demand) | /System/Library/Frameworks/AudioToolbox.framework/.../com.apple.audio.SandboxHelper.xpc | 92.7 | 0.0 | Audio sandbox helper per audio client | UNSURE | Tied to speech/audio clients above; CoreAudio floor agents stay | none proposed | n/a |
| QuickLook group: TextThumbnailExtension 62.3, com.apple.quicklook.ThumbnailsAgent 23.3, QuickLookUIService 14.2, AudiovisualThumbnailExtension 13.0, CGPDFService 14.8 (grouped 127.5) | appexes/XPC | /System/Library/ExtensionKit/Extensions/*Thumbnail*.appex, QuickLookUI.framework | 127.5 (5) | 0.0 | Finder/QuickLook thumbnails + previews | UNSURE | Glance Shelf drag-and-drop and Finder icon views may invoke thumbnails/previews; test Shelf with Finder in icon/gallery view before touching | none proposed (experiment: bootout QuickLookUIService only, then test Shelf) | re-login |
| Wallpaper provider extensions ×10 (Aerials, Image, Legacy, Dynamic, Gradient, Sonoma, Sequoia, Macintosh, NeptuneOne, Controls) | appexes (ExtensionKit) | /System/Library/ExtensionKit/Extensions/Wallpaper*Extension.appex | 82.4 | 0.0 | Wallpaper format providers | UNSURE | Providers register regardless of the chosen picture; static-wallpaper setting may not unload them | none proposed | n/a |
| com.apple.applespell (AppleSpell) | launchd/XPC service | /System/Library/Services/AppleSpell.service | 32.7 | 0.0 | Spell-checking service | UNSURE | On-demand for text fields; Glance text-entry realism may use it; small win vs risk | (test only) bootout gui/502/com.apple.applespell | re-login/respawn on next text field |
| com.apple.avatarsd | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.avatarsd.plist (print-verified) | 23.4 | 0.0 | Avatar/me-card persistence | UNSURE | Feeds sharing sheets/Game Center/me card; plausibly safe but unproven in Glance sharing flows | (test only) disable+bootout gui/502/com.apple.avatarsd | `launchctl enable gui/502/com.apple.avatarsd` |
| com.apple.liveactivitiesd | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.liveactivitiesd.plist (print-verified) | 6.3 | 0.0 | Live Activities daemon | UNSURE | Glance is a notch/Live-Activity-style app; lead should confirm Glance does not register activities through it | (test only) disable+bootout gui/502/com.apple.liveactivitiesd | `launchctl enable gui/502/com.apple.liveactivitiesd` |
| com.apple.replayd | launchd agent ⚠SIP | /System/Library/LaunchAgents/com.apple.replayd.plist (print-verified) | 11.9 | 0.0 | ReplayKit/screen-recording support | UNSURE | Small; possible screenshot/record path involvement unproven either way | (test only) disable+bootout gui/502/com.apple.replayd | `launchctl enable gui/502/com.apple.replayd` |
| com.apple.CoreLocationAgent | launchd agent | /System/Library/LaunchAgents (label as listed) | 22.8 | 0.0 | Location agent (timezone etc.) | UNSURE | Also serves timezone/date-time; Find My off may idle it further, but not proven | none proposed | n/a |
| Google Keystone / GoogleUpdater | third-party agents (stubs) + system daemon | /Library/LaunchAgents/com.google.keystone.agent.plist and com.google.keystone.xpcservice.plist are empty `<dict/>` stubs (cat-verified); real updater is /Library/LaunchDaemons/com.google.GoogleUpdater.wake.system.plist | 0 (no process in twin) | 0.0 | Google app updater | UNSURE | Nothing runs in twin today; per-user disable would be a no-op against the system daemon — needs lead/admin assessment, not a twin trim | none proposed for twin | n/a |
| com.ea.app.backgroundAgent | override entry / system daemon | Enabled in print-disabled overrides; no plist in /Library/LaunchAgents or ~/Library/LaunchAgents, no process; related /Library/LaunchDaemons/com.ea.app.backgroundservice.plist is system-wide | 0 | 0.0 | EA app background service | UNSURE | Not a per-user twin item; system daemon is out of scope for a glance-stage trim | none proposed | n/a |

## 3. Savings estimate and application order

If every DISABLE row is applied (using sample-2 RSS for mediaanalysisd,
disjoint groups, ≈95 named processes):

- **≈2,089 MB RSS saved (≈40.7% of the 5,133 MB sample-2 baseline),
  ≈95 fewer processes** → projected ≈3,044 MB / ≈287 processes remaining.
- CPU: removes the sample-1 `mediaanalysisd` burst (98% of one core during
  photo preheat); steady-state idle CPU was already ≈0.
- Not counted (potential upside, all UNSURE): intents appexes may shrink
  once Siri/Spotlight indexing is off (pool 300 MB); speech voices (117 MB),
  MTL/SetStore/audio helper XPC pools (320 MB combined) should fall with
  their clients; transient mdworkers (≈42 MB) should stop spawning.
- Not counted (zero-RSS rows): Zoom updater prevention, notification
  delivery off, aerials off.

Suggested order (biggest safe win first; re-run the grouped `ps` between
batches and check for respawns — a Mach-service agent that comes back after
`bootout` but stays gone after `disable`+re-login is expected behaviour):

1. Quit Terminal (verify runner log still advances; check Login Items). −141 MB
2. Remove all widgets except Batteries via Edit Widgets; kickstart chronod. −755 MB
3. mediaanalysisd + photoanalysisd/photolibraryd disable+bootout. −131 MB
4. campo + Siri core + suggestd/hybridsearchd disable+bootout; Siri off in Settings. −325 MB
5. Spotlight four-agent disable (+ Privacy pane). −114 MB; test Finder search after.
6. iCloud group (14), then personal-data group (7). −207 MB
7. Home agents, ScreenTime/Classroom agents. −103 MB
8. AI/Biome group (broadest unknowns — test notifications, Focus, AX after). −122 MB
9. Continuity: sharingd, rapportd, useractivityd, ensemble. −74 MB; immediately retest Shelf drag-and-drop, copy/paste, and Glance media keys.
10. Small fry: linkd, SoftwareUpdateNotificationManager, weatherd, mapssyncd, Zoom disables. −59 MB
11. Settings only: notification delivery off; static wallpaper (aerials off). 0 MB claimed.
12. Re-baseline (two `ps` samples ≥30 s apart + grouped sums), then revisit UNSURE rows with fresh numbers, in this order: chronod, usernoted, contactsd group, iconservicesagent experiment, QuickLook group, intents pool recount.

## 4. Needs lead

Reads the guard refused (exit 97) — not circumvented, per instructions:

- `sfltool dumpbtm` — refused as "UI/system action". Background Task
  Management / Login Items for glance-stage therefore unverified directly.
  Indirect evidence: `~/Library/LaunchAgents` contains only twin-runner;
  `/Library/LaunchAgents` contains only Google stubs + Zoom updater;
  gui/502 has no third-party `application.*` services besides Terminal.
  Lead should run `sfltool dumpbtm` (and check Login Items in Settings,
  especially whether Terminal, Zoom login-check, or Microsoft/Tailscale
  updaters are registered login items — their containers exist in
  `~/Library/Containers`, and a `us.zoom.updater.plist` prefs file exists,
  but no processes run).
- `mdutil -s /` and `mdutil -s ~` — refused as "UI/system action".
  Spotlight enabled/disabled state per volume unverified; proposal uses
  launchd disables + Privacy pane instead.
- One script containing an awk `NR>1` comparison was refused as an apparent
  redirect; rewritten without `>` and succeeded. No data lost.

Other couldn't-answer items:

- Widget configuration storage: chronod group container and
  notificationcenterui container both returned "Operation not permitted";
  no defaults key for widget placement was found (`com.apple.chronod` prefs
  contain no widget list). Widget removal must be done in Edit Widgets GUI.
- Screen Time enable state and notification-delivery store live in
  protected containers (`defaults read com.apple.ScreenTimeAgent` →
  container not found; `com.apple.notificationcenterui` domain not found).
- UniversalControl's exact plist path: process pid matched label
  `com.apple.ensemble` in `launchctl print gui/502` services, but its plist
  was not individually printed.
- Whether Terminal was launched manually, by a login item, or by
  reopen-at-login: indeterminate without BTM (above).
- `pluginkit -m` shows registered-but-not-running extensions for all users
  (Microsoft Word/Excel/PowerPoint widgets, Tailscale widgets, Whisky and
  Affinity thumbnail/QuickLook extensions, Safari widget). None had a
  process in the twin, so none cost RSS; "Dock Tile Extension Added"
  style registrations were not observed for glance-stage (only
  `com.apple.dock.controls` matched a dock grep). If the lead wants those
  registrations gone system-wide, that is an admin/all-users operation
  outside a glance-stage trim.
- Newer macOS may respawn some disabled-on-demand Mach services if a
  remaining client asks for them; only post-batch re-measurement can tell
  which DISABLE rows stick.

## 5. Verified directly vs. inferred

Verified directly on the Mac as glance-stage (read-only):

- Two full `ps` samples (~2.5 min apart, plus grouped awk sums between
  them): process counts, RSS, %CPU, etime; top-25 and grouped totals.
- `launchctl list` running labels+PIDs; `launchctl print gui/502` head
  (service counts) and `application.*` grep; `launchctl print user/502`
  head + secd/lsd/trustd.agent prints; `print-disabled` for both domains.
- `launchctl print gui/502/<label>` (path/program/pid/runs/properties) for
  ~45 labels: the big DISABLE candidates, Siri core, AI/biome set,
  personal-data set, misc small agents, and KEEP-floor agents
  (Finder, Dock, ControlCenter, NotificationCenter, wallpaper, tccd,
  pboard, universalaccessd, FontWorker, twin-runner).
- `plutil -p`/`cat` on `/Library/LaunchAgents` (Google stubs empty, Zoom
  updater intervals) and on the twin-runner plist; `ls` of
  `/Library/LaunchAgents`, `/Library/LaunchDaemons` (names),
  `~/Library/LaunchAgents`, `~/Library/Preferences`, containers matching
  widget/notification names.
- Plist keys for mediaanalysisd/campo/corespotlightd/iconservicesagent
  (RunAtLoad/KeepAlive/MachServices presence).
- `defaults read` for com.apple.Spotlight, com.apple.mediaanalysisd
  (photo libraries + preheat timestamp), com.apple.wallpaper,
  com.apple.wallpaper.aerial, com.apple.chronod, com.apple.campo,
  com.apple.siri.context.service, com.apple.dock (persistent-apps =
  default Apple set + Terminal; no widget keys), and the absence of
  com.apple.MobileMeAccounts and com.apple.notificationcenterui domains.
- `pluginkit -m` greps for widget/quicklook/thumbnail/dock registrations.

Inferred from names, labels, plist shapes, and platform knowledge
(reasonable but not directly proven — the lead should confirm where the
table says "test after"):

- "On-demand vs KeepAlive" for labels whose plist was not individually
  plutil'd: inferred from the `properties =` string in `launchctl print`
  (keepalive/runatload appear there when set — confirmed on sharingd,
  NotificationCenter, universalaccessd, campo) and from MachServices
  presence for the four plists checked.
- Group purposes in one line each (e.g. linkd = legacy social links,
  ensemble = Universal Control, hybridsearchd = search suggestions):
  from program paths and label semantics, not from documentation read on
  the machine.
- That disabling Spotlight/Siri parents reduces the intents-appex pool,
  SetStoreUpdateService count, and speech-voice instantiation: plausible
  client→server causation, unmeasured.
- That the account has no Apple ID: inferred from the absent
  MobileMeAccounts domain/file (the task context also states it); account
  stores themselves are protected and were not read.
- That Terminal is not needed by twin-runner: inferred from the runner
  plist (WatchPaths + log file, no tty) — marked "verify first" in the table.
- Savings arithmetic: sums of measured group RSS values (computed on-Mac
  by awk); overlaps between groups were removed by construction
  (e.g. FindMy widgets are in the widget row, FindMy agents in the iCloud
  row; Batteries widget excluded from widget savings; AppleAccountIntents
  counted once, in the iCloud row, though it also appears in the UNSURE
  intents pool).
