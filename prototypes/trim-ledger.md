# Trim ledger — glance-stage (uid 502)
Started 2026-12-12T18:23:56 (Europe/Jakarta host clock). Method: twin/job.py only.

[job] trim-measure-pre --mode readonly rc=0 2026-12-12T18:23:58
### trim-measure-pre (job=trim-measure-pre mode=readonly rc=0) 2026-12-12T18:23:58
```text
TOTAL procs=381 rssMB=4966 widgetprocs=27 widgetrssMB=781
157264 /System/Applications/Siri
137392 /System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal
82240 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77328 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71792 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65120 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
64384 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
TOP10_END
```
MEASURE pre: procs=381 rssMB=4966 widgetprocs=27 widgetrssMB=781
Baseline KEEP CHECK (pre-B1):
[job] trim-keep-pre --mode readonly rc=0 2026-12-12T18:23:58
### trim-keep-pre (job=trim-keep-pre mode=readonly rc=0) 2026-12-12T18:23:58
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP pre: PASS all 13 present

## B1 terminal — 2026-12-12T18:23:58
[job] trim-apply-b1 --mode apply rc=0 2026-12-12T18:24:01
### trim-apply-b1 (job=trim-apply-b1 mode=apply rc=0) 2026-12-12T18:24:01
```text
B1 terminal-quit=0
```
B1 disable rc: n/a (B1/B2 or none)
B1 bootout rc: n/a (B1/B2 or none)
B1 terminal-quit rc=0
[job] trim-measure-b1 --mode readonly rc=0 2026-12-12T18:24:02
### trim-measure-b1 (job=trim-measure-b1 mode=readonly rc=0) 2026-12-12T18:24:02
```text
TOTAL procs=380 rssMB=4886 widgetprocs=27 widgetrssMB=781
157264 /System/Applications/Siri
82112 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77472 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71824 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65632 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
64384 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
54656 /System/Applications/Home.app/Contents/PlugIns/HomeEnergyWidgetsExtension.appex/Contents/MacOS/HomeEnergyWidgetsExtension
TOP10_END
```
MEASURE b1: procs=380 rssMB=4886 widgetprocs=27 widgetrssMB=781
B1 MEASURE delta vs prev: procs -1  rssMB -80 | widgets procs 27->27 rssMB 781->781
[job] trim-keep-b1 --mode readonly rc=0 2026-12-12T18:24:03
### trim-keep-b1 (job=trim-keep-b1 mode=readonly rc=0) 2026-12-12T18:24:03
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP b1: PASS all 13 present
Waiting 20 s before next batch...

## B2 widgets — 2026-12-12T18:24:23
[job] trim-apply-b2 --mode apply rc=0 2026-12-12T18:24:23
### trim-apply-b2 (job=trim-apply-b2 mode=apply rc=0) 2026-12-12T18:24:23
```text
B2 StandardHideWidgets=0
B2 StageManagerHideWidgets=0
Could not kickstart service "com.apple.chronod": 150: Operation not permitted while System Integrity Protection is engaged
B2 chronod-kickstart=150
```
B2 disable rc: n/a (B1/B2 or none)
B2 bootout rc: n/a (B1/B2 or none)
B2 StandardHideWidgets rc=0
B2 StageManagerHideWidgets rc=0
B2 chronod-kickstart rc=150
[job] trim-measure-b2 --mode readonly rc=0 2026-12-12T18:24:26
### trim-measure-b2 (job=trim-measure-b2 mode=readonly rc=0) 2026-12-12T18:24:26
```text
TOTAL procs=380 rssMB=4903 widgetprocs=27 widgetrssMB=781
157216 /System/Applications/Siri
81808 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77440 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71824 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65136 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
64384 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
54656 /System/Applications/Home.app/Contents/PlugIns/HomeEnergyWidgetsExtension.appex/Contents/MacOS/HomeEnergyWidgetsExtension
TOP10_END
```
MEASURE b2: procs=380 rssMB=4903 widgetprocs=27 widgetrssMB=781
B2 MEASURE delta vs prev: procs +0  rssMB +17 | widgets procs 27->27 rssMB 781->781
[job] trim-keep-b2 --mode readonly rc=0 2026-12-12T18:24:26
### trim-keep-b2 (job=trim-keep-b2 mode=readonly rc=0) 2026-12-12T18:24:26
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP b2: PASS all 13 present
Waiting 20 s before next batch...

## B3 labels — 2026-12-12T18:24:46
Labels: gui/502/com.apple.mediaanalysisd, gui/502/com.apple.photoanalysisd, gui/502/com.apple.photolibraryd
[job] trim-exist-b3 --mode readonly rc=0 2026-12-12T18:24:47
### trim-exist-b3 (job=trim-exist-b3 mode=readonly rc=0) 2026-12-12T18:24:47
```text
com.apple.mediaanalysisd yes
com.apple.photoanalysisd yes
com.apple.photolibraryd yes
```
B3 existence: yes=3 no(skipped)=none
[job] trim-apply-b3 --mode apply rc=0 2026-12-12T18:24:49
### trim-apply-b3 (job=trim-apply-b3 mode=apply rc=0) 2026-12-12T18:24:49
```text
com.apple.mediaanalysisd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.mediaanalysisd bootout=150
com.apple.photoanalysisd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.photoanalysisd bootout=150
com.apple.photolibraryd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.photolibraryd bootout=150
```
B3 disable rc: {'com.apple.mediaanalysisd': 0, 'com.apple.photoanalysisd': 0, 'com.apple.photolibraryd': 0}
B3 bootout rc: {'com.apple.mediaanalysisd': 150, 'com.apple.photoanalysisd': 150, 'com.apple.photolibraryd': 150}
[job] trim-measure-b3 --mode readonly rc=0 2026-12-12T18:24:51
### trim-measure-b3 (job=trim-measure-b3 mode=readonly rc=0) 2026-12-12T18:24:51
```text
TOTAL procs=381 rssMB=4923 widgetprocs=27 widgetrssMB=781
157216 /System/Applications/Siri
81760 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77392 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71824 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65136 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
64384 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
54656 /System/Applications/Home.app/Contents/PlugIns/HomeEnergyWidgetsExtension.appex/Contents/MacOS/HomeEnergyWidgetsExtension
TOP10_END
```
MEASURE b3: procs=381 rssMB=4923 widgetprocs=27 widgetrssMB=781
B3 MEASURE delta vs prev: procs +1  rssMB +20 | widgets procs 27->27 rssMB 781->781
[job] trim-keep-b3 --mode readonly rc=0 2026-12-12T18:24:52
### trim-keep-b3 (job=trim-keep-b3 mode=readonly rc=0) 2026-12-12T18:24:52
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP b3: PASS all 13 present
Waiting 20 s before next batch...

## B4 labels — 2026-12-12T18:25:12
Labels: gui/502/com.apple.campo, gui/502/com.apple.siriinferenced, gui/502/com.apple.siriknowledged, gui/502/com.apple.assistantd, gui/502/com.apple.siriactionsd, gui/502/com.apple.assistant_cdmd, gui/502/com.apple.suggestd, gui/502/com.apple.hybridsearchd
[job] trim-exist-b4 --mode readonly rc=0 2026-12-12T18:25:14
### trim-exist-b4 (job=trim-exist-b4 mode=readonly rc=0) 2026-12-12T18:25:14
```text
com.apple.campo yes
com.apple.siriinferenced yes
com.apple.siriknowledged yes
com.apple.assistantd yes
com.apple.siriactionsd yes
com.apple.assistant_cdmd yes
com.apple.suggestd yes
com.apple.hybridsearchd yes
```
B4 existence: yes=8 no(skipped)=none
[job] trim-apply-b4 --mode apply rc=0 2026-12-12T18:25:15
### trim-apply-b4 (job=trim-apply-b4 mode=apply rc=0) 2026-12-12T18:25:15
```text
com.apple.campo disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.campo bootout=150
com.apple.siriinferenced disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.siriinferenced bootout=150
com.apple.siriknowledged disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.siriknowledged bootout=150
com.apple.assistantd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.assistantd bootout=150
com.apple.siriactionsd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.siriactionsd bootout=150
com.apple.assistant_cdmd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.assistant_cdmd bootout=150
com.apple.suggestd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.suggestd bootout=150
com.apple.hybridsearchd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.hybridsearchd bootout=150
```
B4 disable rc: {'com.apple.campo': 0, 'com.apple.siriinferenced': 0, 'com.apple.siriknowledged': 0, 'com.apple.assistantd': 0, 'com.apple.siriactionsd': 0, 'com.apple.assistant_cdmd': 0, 'com.apple.suggestd': 0, 'com.apple.hybridsearchd': 0}
B4 bootout rc: {'com.apple.campo': 150, 'com.apple.siriinferenced': 150, 'com.apple.siriknowledged': 150, 'com.apple.assistantd': 150, 'com.apple.siriactionsd': 150, 'com.apple.assistant_cdmd': 150, 'com.apple.suggestd': 150, 'com.apple.hybridsearchd': 150}
[job] trim-measure-b4 --mode readonly rc=0 2026-12-12T18:25:18
### trim-measure-b4 (job=trim-measure-b4 mode=readonly rc=0) 2026-12-12T18:25:18
```text
TOTAL procs=379 rssMB=4883 widgetprocs=27 widgetrssMB=781
157216 /System/Applications/Siri
81760 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77440 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71824 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65136 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
64384 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
54656 /System/Applications/Home.app/Contents/PlugIns/HomeEnergyWidgetsExtension.appex/Contents/MacOS/HomeEnergyWidgetsExtension
TOP10_END
```
MEASURE b4: procs=379 rssMB=4883 widgetprocs=27 widgetrssMB=781
B4 MEASURE delta vs prev: procs -2  rssMB -40 | widgets procs 27->27 rssMB 781->781
[job] trim-keep-b4 --mode readonly rc=0 2026-12-12T18:25:18
### trim-keep-b4 (job=trim-keep-b4 mode=readonly rc=0) 2026-12-12T18:25:18
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP b4: PASS all 13 present
Waiting 20 s before next batch...

## B5 labels — 2026-12-12T18:25:38
Labels: gui/502/com.apple.corespotlightd, gui/502/com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9, gui/502/com.apple.spotlightknowledged.updater, user/502/com.apple.metadata.mdbulkimport
[job] trim-exist-b5 --mode readonly rc=0 2026-12-12T18:25:39
### trim-exist-b5 (job=trim-exist-b5 mode=readonly rc=0) 2026-12-12T18:25:39
```text
com.apple.corespotlightd yes
com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9 yes
com.apple.spotlightknowledged.updater yes
com.apple.metadata.mdbulkimport yes
```
B5 existence: yes=4 no(skipped)=none
[job] trim-apply-b5 --mode apply rc=0 2026-12-12T18:25:41
### trim-apply-b5 (job=trim-apply-b5 mode=apply rc=0) 2026-12-12T18:25:41
```text
com.apple.corespotlightd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.corespotlightd bootout=150
com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9 disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9 bootout=150
com.apple.spotlightknowledged.updater disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.spotlightknowledged.updater bootout=150
com.apple.metadata.mdbulkimport disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.metadata.mdbulkimport bootout=150
```
B5 disable rc: {'com.apple.corespotlightd': 0, 'com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9': 0, 'com.apple.spotlightknowledged.updater': 0, 'com.apple.metadata.mdbulkimport': 0}
B5 bootout rc: {'com.apple.corespotlightd': 150, 'com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9': 150, 'com.apple.spotlightknowledged.updater': 150, 'com.apple.metadata.mdbulkimport': 150}
[job] trim-measure-b5 --mode readonly rc=0 2026-12-12T18:25:43
### trim-measure-b5 (job=trim-measure-b5 mode=readonly rc=0) 2026-12-12T18:25:43
```text
TOTAL procs=379 rssMB=4884 widgetprocs=27 widgetrssMB=781
157216 /System/Applications/Siri
81760 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77440 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71824 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65360 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
65136 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
54656 /System/Applications/Home.app/Contents/PlugIns/HomeEnergyWidgetsExtension.appex/Contents/MacOS/HomeEnergyWidgetsExtension
TOP10_END
```
MEASURE b5: procs=379 rssMB=4884 widgetprocs=27 widgetrssMB=781
B5 MEASURE delta vs prev: procs +0  rssMB +1 | widgets procs 27->27 rssMB 781->781
[job] trim-keep-b5 --mode readonly rc=0 2026-12-12T18:25:44
### trim-keep-b5 (job=trim-keep-b5 mode=readonly rc=0) 2026-12-12T18:25:44
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP b5: PASS all 13 present
Waiting 20 s before next batch...

## B6 labels — 2026-12-12T18:26:04
Labels: gui/502/com.apple.amsengagementd, gui/502/com.apple.cloudd, gui/502/com.apple.icloud.searchpartyuseragent, gui/502/com.apple.amsaccountsd, gui/502/com.apple.findmy.findmylocateagent, gui/502/com.apple.itunescloudd, gui/502/com.apple.icloud.findmydeviced.findmydevice-user-agent, gui/502/com.apple.familycircled, gui/502/com.apple.appleaccountd, gui/502/com.apple.bird, gui/502/com.apple.akd, gui/502/com.apple.cloudphotod, gui/502/com.apple.cksharingmanagementd
[job] trim-exist-b6 --mode readonly rc=0 2026-12-12T18:26:06
### trim-exist-b6 (job=trim-exist-b6 mode=readonly rc=0) 2026-12-12T18:26:06
```text
com.apple.amsengagementd yes
com.apple.cloudd yes
com.apple.icloud.searchpartyuseragent yes
com.apple.amsaccountsd yes
com.apple.findmy.findmylocateagent yes
com.apple.itunescloudd yes
com.apple.icloud.findmydeviced.findmydevice-user-agent yes
com.apple.familycircled yes
com.apple.appleaccountd yes
com.apple.bird yes
com.apple.akd yes
com.apple.cloudphotod yes
com.apple.cksharingmanagementd yes
```
B6 existence: yes=13 no(skipped)=none
[job] trim-apply-b6 --mode apply rc=0 2026-12-12T18:26:07
### trim-apply-b6 (job=trim-apply-b6 mode=apply rc=0) 2026-12-12T18:26:07
```text
com.apple.amsengagementd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.amsengagementd bootout=150
com.apple.cloudd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.cloudd bootout=150
com.apple.icloud.searchpartyuseragent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.icloud.searchpartyuseragent bootout=150
com.apple.amsaccountsd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.amsaccountsd bootout=150
com.apple.findmy.findmylocateagent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.findmy.findmylocateagent bootout=150
com.apple.itunescloudd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.itunescloudd bootout=150
com.apple.icloud.findmydeviced.findmydevice-user-agent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.icloud.findmydeviced.findmydevice-user-agent bootout=150
com.apple.familycircled disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.familycircled bootout=150
com.apple.appleaccountd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.appleaccountd bootout=150
com.apple.bird disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.bird bootout=150
com.apple.akd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.akd bootout=150
com.apple.cloudphotod disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.cloudphotod bootout=150
com.apple.cksharingmanagementd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.cksharingmanagementd bootout=150
```
B6 disable rc: {'com.apple.amsengagementd': 0, 'com.apple.cloudd': 0, 'com.apple.icloud.searchpartyuseragent': 0, 'com.apple.amsaccountsd': 0, 'com.apple.findmy.findmylocateagent': 0, 'com.apple.itunescloudd': 0, 'com.apple.icloud.findmydeviced.findmydevice-user-agent': 0, 'com.apple.familycircled': 0, 'com.apple.appleaccountd': 0, 'com.apple.bird': 0, 'com.apple.akd': 0, 'com.apple.cloudphotod': 0, 'com.apple.cksharingmanagementd': 0}
B6 bootout rc: {'com.apple.amsengagementd': 150, 'com.apple.cloudd': 150, 'com.apple.icloud.searchpartyuseragent': 150, 'com.apple.amsaccountsd': 150, 'com.apple.findmy.findmylocateagent': 150, 'com.apple.itunescloudd': 150, 'com.apple.icloud.findmydeviced.findmydevice-user-agent': 150, 'com.apple.familycircled': 150, 'com.apple.appleaccountd': 150, 'com.apple.bird': 150, 'com.apple.akd': 150, 'com.apple.cloudphotod': 150, 'com.apple.cksharingmanagementd': 150}
[job] trim-measure-b6 --mode readonly rc=0 2026-12-12T18:26:10
### trim-measure-b6 (job=trim-measure-b6 mode=readonly rc=0) 2026-12-12T18:26:10
```text
TOTAL procs=379 rssMB=4884 widgetprocs=27 widgetrssMB=781
157216 /System/Applications/Siri
81760 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77392 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71824 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65312 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
65136 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
54656 /System/Applications/Home.app/Contents/PlugIns/HomeEnergyWidgetsExtension.appex/Contents/MacOS/HomeEnergyWidgetsExtension
TOP10_END
```
MEASURE b6: procs=379 rssMB=4884 widgetprocs=27 widgetrssMB=781
B6 MEASURE delta vs prev: procs +0  rssMB +0 | widgets procs 27->27 rssMB 781->781
[job] trim-keep-b6 --mode readonly rc=0 2026-12-12T18:26:10
### trim-keep-b6 (job=trim-keep-b6 mode=readonly rc=0) 2026-12-12T18:26:10
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP b6: PASS all 13 present
Waiting 20 s before next batch...

## B7 labels — 2026-12-12T18:26:30
Labels: gui/502/com.apple.calaccessd, gui/502/com.apple.remindd, gui/502/com.apple.dataaccess.dataaccessd, gui/502/com.apple.email.maild, gui/502/com.apple.parsecd, gui/502/com.apple.proactived, gui/502/com.apple.sociallayerd
[job] trim-exist-b7 --mode readonly rc=0 2026-12-12T18:26:31
### trim-exist-b7 (job=trim-exist-b7 mode=readonly rc=0) 2026-12-12T18:26:31
```text
com.apple.calaccessd yes
com.apple.remindd yes
com.apple.dataaccess.dataaccessd yes
com.apple.email.maild yes
com.apple.parsecd yes
com.apple.proactived yes
com.apple.sociallayerd yes
```
B7 existence: yes=7 no(skipped)=none
[job] trim-apply-b7 --mode apply rc=0 2026-12-12T18:26:33
### trim-apply-b7 (job=trim-apply-b7 mode=apply rc=0) 2026-12-12T18:26:33
```text
com.apple.calaccessd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.calaccessd bootout=150
com.apple.remindd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.remindd bootout=150
com.apple.dataaccess.dataaccessd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.dataaccess.dataaccessd bootout=150
com.apple.email.maild disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.email.maild bootout=150
com.apple.parsecd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.parsecd bootout=150
com.apple.proactived disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.proactived bootout=150
com.apple.sociallayerd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.sociallayerd bootout=150
```
B7 disable rc: {'com.apple.calaccessd': 0, 'com.apple.remindd': 0, 'com.apple.dataaccess.dataaccessd': 0, 'com.apple.email.maild': 0, 'com.apple.parsecd': 0, 'com.apple.proactived': 0, 'com.apple.sociallayerd': 0}
B7 bootout rc: {'com.apple.calaccessd': 150, 'com.apple.remindd': 150, 'com.apple.dataaccess.dataaccessd': 150, 'com.apple.email.maild': 150, 'com.apple.parsecd': 150, 'com.apple.proactived': 150, 'com.apple.sociallayerd': 150}
[job] trim-measure-b7 --mode readonly rc=0 2026-12-12T18:26:35
### trim-measure-b7 (job=trim-measure-b7 mode=readonly rc=0) 2026-12-12T18:26:35
```text
TOTAL procs=379 rssMB=4885 widgetprocs=27 widgetrssMB=781
157216 /System/Applications/Siri
81792 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77392 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71824 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65312 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
65136 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
54656 /System/Applications/Home.app/Contents/PlugIns/HomeEnergyWidgetsExtension.appex/Contents/MacOS/HomeEnergyWidgetsExtension
TOP10_END
```
MEASURE b7: procs=379 rssMB=4885 widgetprocs=27 widgetrssMB=781
B7 MEASURE delta vs prev: procs +0  rssMB +1 | widgets procs 27->27 rssMB 781->781
[job] trim-keep-b7 --mode readonly rc=0 2026-12-12T18:26:36
### trim-keep-b7 (job=trim-keep-b7 mode=readonly rc=0) 2026-12-12T18:26:36
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP b7: PASS all 13 present
Waiting 20 s before next batch...

## B8 labels — 2026-12-12T18:26:56
Labels: gui/502/com.apple.homed, gui/502/com.apple.homeenergyd, gui/502/com.apple.homeeventsd, gui/502/com.apple.ScreenTimeAgent, gui/502/com.apple.ScreenTimeSettingsAgent, gui/502/com.apple.ManagedSettingsAgent, gui/502/com.apple.studentd, gui/502/com.apple.FamilyControlsAgent
[job] trim-exist-b8 --mode readonly rc=0 2026-12-12T18:26:56
### trim-exist-b8 (job=trim-exist-b8 mode=readonly rc=0) 2026-12-12T18:26:56
```text
com.apple.homed yes
com.apple.homeenergyd yes
com.apple.homeeventsd yes
com.apple.ScreenTimeAgent yes
com.apple.ScreenTimeSettingsAgent yes
com.apple.ManagedSettingsAgent yes
com.apple.studentd yes
com.apple.FamilyControlsAgent yes
```
B8 existence: yes=8 no(skipped)=none
[job] trim-apply-b8 --mode apply rc=0 2026-12-12T18:26:58
### trim-apply-b8 (job=trim-apply-b8 mode=apply rc=0) 2026-12-12T18:26:58
```text
com.apple.homed disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.homed bootout=150
com.apple.homeenergyd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.homeenergyd bootout=150
com.apple.homeeventsd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.homeeventsd bootout=150
com.apple.ScreenTimeAgent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.ScreenTimeAgent bootout=150
com.apple.ScreenTimeSettingsAgent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.ScreenTimeSettingsAgent bootout=150
com.apple.ManagedSettingsAgent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.ManagedSettingsAgent bootout=150
com.apple.studentd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.studentd bootout=150
com.apple.FamilyControlsAgent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.FamilyControlsAgent bootout=150
```
B8 disable rc: {'com.apple.homed': 0, 'com.apple.homeenergyd': 0, 'com.apple.homeeventsd': 0, 'com.apple.ScreenTimeAgent': 0, 'com.apple.ScreenTimeSettingsAgent': 0, 'com.apple.ManagedSettingsAgent': 0, 'com.apple.studentd': 0, 'com.apple.FamilyControlsAgent': 0}
B8 bootout rc: {'com.apple.homed': 150, 'com.apple.homeenergyd': 150, 'com.apple.homeeventsd': 150, 'com.apple.ScreenTimeAgent': 150, 'com.apple.ScreenTimeSettingsAgent': 150, 'com.apple.ManagedSettingsAgent': 150, 'com.apple.studentd': 150, 'com.apple.FamilyControlsAgent': 150}
[job] trim-measure-b8 --mode readonly rc=0 2026-12-12T18:27:00
### trim-measure-b8 (job=trim-measure-b8 mode=readonly rc=0) 2026-12-12T18:27:00
```text
TOTAL procs=381 rssMB=4924 widgetprocs=27 widgetrssMB=781
157216 /System/Applications/Siri
81776 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77392 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71824 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65312 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
65136 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
54656 /System/Applications/Home.app/Contents/PlugIns/HomeEnergyWidgetsExtension.appex/Contents/MacOS/HomeEnergyWidgetsExtension
TOP10_END
```
MEASURE b8: procs=381 rssMB=4924 widgetprocs=27 widgetrssMB=781
B8 MEASURE delta vs prev: procs +2  rssMB +39 | widgets procs 27->27 rssMB 781->781
[job] trim-keep-b8 --mode readonly rc=0 2026-12-12T18:27:01
### trim-keep-b8 (job=trim-keep-b8 mode=readonly rc=0) 2026-12-12T18:27:01
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP b8: PASS all 13 present
Waiting 20 s before next batch...

## B9 labels — 2026-12-12T18:27:21
Labels: gui/502/com.apple.tipsd, gui/502/com.apple.ap.promotedcontentd, gui/502/com.apple.ap.adprivacyd, gui/502/com.apple.GamePolicyAgent, gui/502/com.apple.GameController.gamecontrolleragentd, gui/502/com.apple.coreservices.useractivityd, gui/502/com.apple.ensemble, gui/502/com.apple.linkd, gui/502/com.apple.SoftwareUpdateNotificationManager, gui/502/com.apple.weatherd, gui/502/com.apple.Maps.mapssyncd, gui/502/us.zoom.updater, gui/502/us.zoom.updater.login.check
[job] trim-exist-b9 --mode readonly rc=0 2026-12-12T18:27:22
### trim-exist-b9 (job=trim-exist-b9 mode=readonly rc=0) 2026-12-12T18:27:22
```text
com.apple.tipsd yes
com.apple.ap.promotedcontentd yes
com.apple.ap.adprivacyd yes
com.apple.GamePolicyAgent yes
com.apple.GameController.gamecontrolleragentd yes
com.apple.coreservices.useractivityd yes
com.apple.ensemble yes
com.apple.linkd yes
com.apple.SoftwareUpdateNotificationManager yes
com.apple.weatherd yes
com.apple.Maps.mapssyncd yes
us.zoom.updater yes
us.zoom.updater.login.check yes
```
B9 existence: yes=13 no(skipped)=none
[job] trim-apply-b9 --mode apply rc=0 2026-12-12T18:27:24
### trim-apply-b9 (job=trim-apply-b9 mode=apply rc=0) 2026-12-12T18:27:24
```text
com.apple.tipsd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.tipsd bootout=150
com.apple.ap.promotedcontentd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.ap.promotedcontentd bootout=150
com.apple.ap.adprivacyd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.ap.adprivacyd bootout=150
com.apple.GamePolicyAgent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.GamePolicyAgent bootout=150
com.apple.GameController.gamecontrolleragentd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.GameController.gamecontrolleragentd bootout=150
com.apple.coreservices.useractivityd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.coreservices.useractivityd bootout=150
com.apple.ensemble disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.ensemble bootout=150
com.apple.linkd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.linkd bootout=150
com.apple.SoftwareUpdateNotificationManager disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.SoftwareUpdateNotificationManager bootout=150
com.apple.weatherd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.weatherd bootout=150
com.apple.Maps.mapssyncd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.Maps.mapssyncd bootout=150
us.zoom.updater disable=0
us.zoom.updater bootout=0
us.zoom.updater.login.check disable=0
us.zoom.updater.login.check bootout=0
```
B9 disable rc: {'com.apple.tipsd': 0, 'com.apple.ap.promotedcontentd': 0, 'com.apple.ap.adprivacyd': 0, 'com.apple.GamePolicyAgent': 0, 'com.apple.GameController.gamecontrolleragentd': 0, 'com.apple.coreservices.useractivityd': 0, 'com.apple.ensemble': 0, 'com.apple.linkd': 0, 'com.apple.SoftwareUpdateNotificationManager': 0, 'com.apple.weatherd': 0, 'com.apple.Maps.mapssyncd': 0, 'us.zoom.updater': 0, 'us.zoom.updater.login.check': 0}
B9 bootout rc: {'com.apple.tipsd': 150, 'com.apple.ap.promotedcontentd': 150, 'com.apple.ap.adprivacyd': 150, 'com.apple.GamePolicyAgent': 150, 'com.apple.GameController.gamecontrolleragentd': 150, 'com.apple.coreservices.useractivityd': 150, 'com.apple.ensemble': 150, 'com.apple.linkd': 150, 'com.apple.SoftwareUpdateNotificationManager': 150, 'com.apple.weatherd': 150, 'com.apple.Maps.mapssyncd': 150, 'us.zoom.updater': 0, 'us.zoom.updater.login.check': 0}
[job] trim-measure-b9 --mode readonly rc=0 2026-12-12T18:27:25
### trim-measure-b9 (job=trim-measure-b9 mode=readonly rc=0) 2026-12-12T18:27:25
```text
TOTAL procs=381 rssMB=4924 widgetprocs=27 widgetrssMB=781
157216 /System/Applications/Siri
81776 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77392 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71824 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65312 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
65136 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
54656 /System/Applications/Home.app/Contents/PlugIns/HomeEnergyWidgetsExtension.appex/Contents/MacOS/HomeEnergyWidgetsExtension
TOP10_END
```
MEASURE b9: procs=381 rssMB=4924 widgetprocs=27 widgetrssMB=781
B9 MEASURE delta vs prev: procs +0  rssMB +0 | widgets procs 27->27 rssMB 781->781
[job] trim-keep-b9 --mode readonly rc=0 2026-12-12T18:27:26
### trim-keep-b9 (job=trim-keep-b9 mode=readonly rc=0) 2026-12-12T18:27:26
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP b9: PASS all 13 present
Waiting 20 s before next batch...

## B10 labels — 2026-12-12T18:27:46
Labels: gui/502/com.apple.BiomeAgent, gui/502/com.apple.ContextStoreAgent, gui/502/com.apple.duetexpertd, gui/502/com.apple.knowledge-agent, gui/502/com.apple.intelligencecontextd, gui/502/com.apple.intelligenceflowd, gui/502/com.apple.knowledgeconstructiond, gui/502/com.apple.intelligencetasksd, gui/502/com.apple.generativeexperiencesd, gui/502/com.apple.visualintelligenced
[job] trim-exist-b10 --mode readonly rc=0 2026-12-12T18:27:47
### trim-exist-b10 (job=trim-exist-b10 mode=readonly rc=0) 2026-12-12T18:27:47
```text
com.apple.BiomeAgent yes
com.apple.ContextStoreAgent yes
com.apple.duetexpertd yes
com.apple.knowledge-agent yes
com.apple.intelligencecontextd yes
com.apple.intelligenceflowd yes
com.apple.knowledgeconstructiond yes
com.apple.intelligencetasksd yes
com.apple.generativeexperiencesd yes
com.apple.visualintelligenced yes
```
B10 existence: yes=10 no(skipped)=none
[job] trim-apply-b10 --mode apply rc=0 2026-12-12T18:27:50
### trim-apply-b10 (job=trim-apply-b10 mode=apply rc=0) 2026-12-12T18:27:50
```text
com.apple.BiomeAgent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.BiomeAgent bootout=150
com.apple.ContextStoreAgent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.ContextStoreAgent bootout=150
com.apple.duetexpertd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.duetexpertd bootout=150
com.apple.knowledge-agent disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.knowledge-agent bootout=150
com.apple.intelligencecontextd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.intelligencecontextd bootout=150
com.apple.intelligenceflowd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.intelligenceflowd bootout=150
com.apple.knowledgeconstructiond disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.knowledgeconstructiond bootout=150
com.apple.intelligencetasksd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.intelligencetasksd bootout=150
com.apple.generativeexperiencesd disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.generativeexperiencesd bootout=150
com.apple.visualintelligenced disable=0
Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged
com.apple.visualintelligenced bootout=150
```
B10 disable rc: {'com.apple.BiomeAgent': 0, 'com.apple.ContextStoreAgent': 0, 'com.apple.duetexpertd': 0, 'com.apple.knowledge-agent': 0, 'com.apple.intelligencecontextd': 0, 'com.apple.intelligenceflowd': 0, 'com.apple.knowledgeconstructiond': 0, 'com.apple.intelligencetasksd': 0, 'com.apple.generativeexperiencesd': 0, 'com.apple.visualintelligenced': 0}
B10 bootout rc: {'com.apple.BiomeAgent': 150, 'com.apple.ContextStoreAgent': 150, 'com.apple.duetexpertd': 150, 'com.apple.knowledge-agent': 150, 'com.apple.intelligencecontextd': 150, 'com.apple.intelligenceflowd': 150, 'com.apple.knowledgeconstructiond': 150, 'com.apple.intelligencetasksd': 150, 'com.apple.generativeexperiencesd': 150, 'com.apple.visualintelligenced': 150}
[job] trim-measure-b10 --mode readonly rc=0 2026-12-12T18:27:51
### trim-measure-b10 (job=trim-measure-b10 mode=readonly rc=0) 2026-12-12T18:27:51
```text
TOTAL procs=379 rssMB=4885 widgetprocs=27 widgetrssMB=781
157216 /System/Applications/Siri
81776 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/corespotlightd
77440 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
71824 /System/Library/CoreServices/iconservicesagent
69296 /System/Applications/Stocks.app/Contents/PlugIns/StocksWidget.appex/Contents/MacOS/StocksWidget
65312 /System/Library/PrivateFrameworks/MediaAnalysis.framework/Versions/A/mediaanalysisd
65136 /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter
63760 /System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension
58448 /System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget
54656 /System/Applications/Home.app/Contents/PlugIns/HomeEnergyWidgetsExtension.appex/Contents/MacOS/HomeEnergyWidgetsExtension
TOP10_END
```
MEASURE b10: procs=379 rssMB=4885 widgetprocs=27 widgetrssMB=781
B10 MEASURE delta vs prev: procs -2  rssMB -39 | widgets procs 27->27 rssMB 781->781
[job] trim-keep-b10 --mode readonly rc=0 2026-12-12T18:27:52
### trim-keep-b10 (job=trim-keep-b10 mode=readonly rc=0) 2026-12-12T18:27:52
```text
com.apple.Finder pid=74989
com.apple.Dock.agent pid=74987
com.apple.SystemUIServer.agent pid=74988
com.apple.controlcenter pid=73841
com.apple.WindowManager.agent pid=73672
com.apple.notificationcenterui.agent pid=73737
com.apple.pboard pid=73649
com.apple.universalaccessd pid=73645
com.apple.tccd pid=73655
com.apple.sharingd pid=73939
com.apple.TextInputMenuAgent pid=75009
com.apple.wallpaper.agent pid=73676
	pid = 72292
KEEP_DONE
```
KEEP b10: PASS all 13 present

## Respawn check (~60 s after B10)
[job] trim-respawn --mode readonly rc=0 2026-12-12T18:28:54
### trim-respawn (job=trim-respawn mode=readonly rc=0) 2026-12-12T18:28:54
```text
RESPAWN com.apple.mediaanalysisd
	pid = 73696
RESPAWN com.apple.photoanalysisd
	pid = 74068
RESPAWN com.apple.photolibraryd
	pid = 74345
RESPAWN com.apple.campo
	pid = 74994
RESPAWN com.apple.siriinferenced
	pid = 73730
RESPAWN com.apple.siriknowledged
	pid = 73729
RESPAWN com.apple.assistantd
	pid = 73771
RESPAWN com.apple.siriactionsd
	pid = 73669
RESPAWN com.apple.assistant_cdmd
	pid = 73790
RESPAWN com.apple.suggestd
	pid = 75090
RESPAWN com.apple.hybridsearchd
	pid = 74045
RESPAWN com.apple.corespotlightd
	pid = 73693
RESPAWN com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9
	pid = 74026
RESPAWN com.apple.spotlightknowledged.updater
	pid = 73710
RESPAWN com.apple.metadata.mdbulkimport
	pid = 72279
RESPAWN com.apple.amsengagementd
	pid = 73798
RESPAWN com.apple.cloudd
	pid = 73666
RESPAWN com.apple.icloud.searchpartyuseragent
	pid = 73699
RESPAWN com.apple.amsaccountsd
	pid = 73796
RESPAWN com.apple.findmy.findmylocateagent
	pid = 73713
RESPAWN com.apple.itunescloudd
	pid = 73822
RESPAWN com.apple.icloud.findmydeviced.findmydevice-user-agent
	pid = 73716
RESPAWN com.apple.familycircled
	pid = 73747
RESPAWN com.apple.appleaccountd
	pid = 73724
RESPAWN com.apple.bird
	pid = 73966
RESPAWN com.apple.akd
	pid = 74092
RESPAWN com.apple.cloudphotod
	pid = 75114
RESPAWN com.apple.cksharingmanagementd
	pid = 75181
RESPAWN com.apple.calaccessd
	pid = 73847
RESPAWN com.apple.remindd
	pid = 75286
RESPAWN com.apple.dataaccess.dataaccessd
	pid = 73931
RESPAWN com.apple.email.maild
	pid = 73728
RESPAWN com.apple.parsecd
	pid = 73806
RESPAWN com.apple.proactived
	pid = 73930
RESPAWN com.apple.sociallayerd
	pid = 73949
RESPAWN com.apple.homed
	pid = 73808
RESPAWN com.apple.homeenergyd
	pid = 75787
RESPAWN com.apple.homeeventsd
	pid = 74163
RESPAWN com.apple.ScreenTimeAgent
	pid = 73732
RESPAWN com.apple.ScreenTimeSettingsAgent
	pid = 73745
RESPAWN com.apple.ManagedSettingsAgent
	pid = 73738
RESPAWN com.apple.studentd
	pid = 73922
RESPAWN com.apple.FamilyControlsAgent
	pid = 73765
RESPAWN com.apple.tipsd
	pid = 75113
RESPAWN com.apple.ap.promotedcontentd
	pid = 75121
RESPAWN com.apple.ap.adprivacyd
	pid = 75115
RESPAWN com.apple.GamePolicyAgent
	pid = 74076
RESPAWN com.apple.GameController.gamecontrolleragentd
	pid = 73761
RESPAWN com.apple.coreservices.useractivityd
	pid = 73832
RESPAWN com.apple.ensemble
	pid = 73843
RESPAWN com.apple.linkd
	pid = 73668
RESPAWN com.apple.SoftwareUpdateNotificationManager
	pid = 73936
RESPAWN com.apple.weatherd
	pid = 75117
RESPAWN com.apple.Maps.mapssyncd
	pid = 73919
RESPAWN us.zoom.updater
Bad request.
Could not find service "us.zoom.updater" in domain for user gui: 502
RESPAWN us.zoom.updater.login.check
Bad request.
Could not find service "us.zoom.updater.login.check" in domain for user gui: 502
RESPAWN com.apple.BiomeAgent
	pid = 73653
RESPAWN com.apple.ContextStoreAgent
	pid = 73772
RESPAWN com.apple.duetexpertd
	pid = 74650
RESPAWN com.apple.knowledge-agent
	pid = 73706
RESPAWN com.apple.intelligencecontextd
	pid = 73797
RESPAWN com.apple.intelligenceflowd
	pid = 73792
RESPAWN com.apple.knowledgeconstructiond
	pid = 75180
RESPAWN com.apple.intelligencetasksd
	pid = 75239
RESPAWN com.apple.generativeexperiencesd
	pid = 73786
RESPAWN com.apple.visualintelligenced
	pid = 75238
```
Respawned (pid present ~60 s after B10): ['com.apple.mediaanalysisd', 'com.apple.photoanalysisd', 'com.apple.photolibraryd', 'com.apple.campo', 'com.apple.siriinferenced', 'com.apple.siriknowledged', 'com.apple.assistantd', 'com.apple.siriactionsd', 'com.apple.assistant_cdmd', 'com.apple.suggestd', 'com.apple.hybridsearchd', 'com.apple.corespotlightd', 'com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9', 'com.apple.spotlightknowledged.updater', 'com.apple.metadata.mdbulkimport', 'com.apple.amsengagementd', 'com.apple.cloudd', 'com.apple.icloud.searchpartyuseragent', 'com.apple.amsaccountsd', 'com.apple.findmy.findmylocateagent', 'com.apple.itunescloudd', 'com.apple.icloud.findmydeviced.findmydevice-user-agent', 'com.apple.familycircled', 'com.apple.appleaccountd', 'com.apple.bird', 'com.apple.akd', 'com.apple.cloudphotod', 'com.apple.cksharingmanagementd', 'com.apple.calaccessd', 'com.apple.remindd', 'com.apple.dataaccess.dataaccessd', 'com.apple.email.maild', 'com.apple.parsecd', 'com.apple.proactived', 'com.apple.sociallayerd', 'com.apple.homed', 'com.apple.homeenergyd', 'com.apple.homeeventsd', 'com.apple.ScreenTimeAgent', 'com.apple.ScreenTimeSettingsAgent', 'com.apple.ManagedSettingsAgent', 'com.apple.studentd', 'com.apple.FamilyControlsAgent', 'com.apple.tipsd', 'com.apple.ap.promotedcontentd', 'com.apple.ap.adprivacyd', 'com.apple.GamePolicyAgent', 'com.apple.GameController.gamecontrolleragentd', 'com.apple.coreservices.useractivityd', 'com.apple.ensemble', 'com.apple.linkd', 'com.apple.SoftwareUpdateNotificationManager', 'com.apple.weatherd', 'com.apple.Maps.mapssyncd', 'com.apple.BiomeAgent', 'com.apple.ContextStoreAgent', 'com.apple.duetexpertd', 'com.apple.knowledge-agent', 'com.apple.intelligencecontextd', 'com.apple.intelligenceflowd', 'com.apple.knowledgeconstructiond', 'com.apple.intelligencetasksd', 'com.apple.generativeexperiencesd', 'com.apple.visualintelligenced']
Not respawned: ['us.zoom.updater', 'us.zoom.updater.login.check']

## Summary
Start: procs=381 rssMB=4966 widgets=27/781MB
End:   procs=379 rssMB=4885 widgets=27/781MB
Totals saved: procs -2 rssMB -81
Batch B1: procs 381->380 rssMB 4966->4886 (saved 80 MB, 1 procs)
Batch B2: procs 380->380 rssMB 4886->4903 (saved -17 MB, 0 procs)
Batch B3: procs 380->381 rssMB 4903->4923 (saved -20 MB, -1 procs)
Batch B4: procs 381->379 rssMB 4923->4883 (saved 40 MB, 2 procs)
Batch B5: procs 379->379 rssMB 4883->4884 (saved -1 MB, 0 procs)
Batch B6: procs 379->379 rssMB 4884->4884 (saved 0 MB, 0 procs)
Batch B7: procs 379->379 rssMB 4884->4885 (saved -1 MB, 0 procs)
Batch B8: procs 379->381 rssMB 4885->4924 (saved -39 MB, -2 procs)
Batch B9: procs 381->381 rssMB 4924->4924 (saved 0 MB, 0 procs)
Batch B10: procs 381->379 rssMB 4924->4885 (saved 39 MB, 2 procs)
Labels whose disable failed: none

## Full undo script
```sh
# B1: relaunch Terminal if quit (osascript -e 'tell application "Terminal" to quit saving no' was B1)
# B2 defaults back to false:
defaults write com.apple.WindowManager StandardHideWidgets -bool false
defaults write com.apple.WindowManager StageManagerHideWidgets -bool false
launchctl enable gui/502/com.apple.mediaanalysisd
launchctl enable gui/502/com.apple.photoanalysisd
launchctl enable gui/502/com.apple.photolibraryd
launchctl enable gui/502/com.apple.campo
launchctl enable gui/502/com.apple.siriinferenced
launchctl enable gui/502/com.apple.siriknowledged
launchctl enable gui/502/com.apple.assistantd
launchctl enable gui/502/com.apple.siriactionsd
launchctl enable gui/502/com.apple.assistant_cdmd
launchctl enable gui/502/com.apple.suggestd
launchctl enable gui/502/com.apple.hybridsearchd
launchctl enable gui/502/com.apple.corespotlightd
launchctl enable gui/502/com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9
launchctl enable gui/502/com.apple.spotlightknowledged.updater
launchctl enable user/502/com.apple.metadata.mdbulkimport
launchctl enable gui/502/com.apple.amsengagementd
launchctl enable gui/502/com.apple.cloudd
launchctl enable gui/502/com.apple.icloud.searchpartyuseragent
launchctl enable gui/502/com.apple.amsaccountsd
launchctl enable gui/502/com.apple.findmy.findmylocateagent
launchctl enable gui/502/com.apple.itunescloudd
launchctl enable gui/502/com.apple.icloud.findmydeviced.findmydevice-user-agent
launchctl enable gui/502/com.apple.familycircled
launchctl enable gui/502/com.apple.appleaccountd
launchctl enable gui/502/com.apple.bird
launchctl enable gui/502/com.apple.akd
launchctl enable gui/502/com.apple.cloudphotod
launchctl enable gui/502/com.apple.cksharingmanagementd
launchctl enable gui/502/com.apple.calaccessd
launchctl enable gui/502/com.apple.remindd
launchctl enable gui/502/com.apple.dataaccess.dataaccessd
launchctl enable gui/502/com.apple.email.maild
launchctl enable gui/502/com.apple.parsecd
launchctl enable gui/502/com.apple.proactived
launchctl enable gui/502/com.apple.sociallayerd
launchctl enable gui/502/com.apple.homed
launchctl enable gui/502/com.apple.homeenergyd
launchctl enable gui/502/com.apple.homeeventsd
launchctl enable gui/502/com.apple.ScreenTimeAgent
launchctl enable gui/502/com.apple.ScreenTimeSettingsAgent
launchctl enable gui/502/com.apple.ManagedSettingsAgent
launchctl enable gui/502/com.apple.studentd
launchctl enable gui/502/com.apple.FamilyControlsAgent
launchctl enable gui/502/com.apple.tipsd
launchctl enable gui/502/com.apple.ap.promotedcontentd
launchctl enable gui/502/com.apple.ap.adprivacyd
launchctl enable gui/502/com.apple.GamePolicyAgent
launchctl enable gui/502/com.apple.GameController.gamecontrolleragentd
launchctl enable gui/502/com.apple.coreservices.useractivityd
launchctl enable gui/502/com.apple.ensemble
launchctl enable gui/502/com.apple.linkd
launchctl enable gui/502/com.apple.SoftwareUpdateNotificationManager
launchctl enable gui/502/com.apple.weatherd
launchctl enable gui/502/com.apple.Maps.mapssyncd
launchctl enable gui/502/us.zoom.updater
launchctl enable gui/502/us.zoom.updater.login.check
launchctl enable gui/502/com.apple.BiomeAgent
launchctl enable gui/502/com.apple.ContextStoreAgent
launchctl enable gui/502/com.apple.duetexpertd
launchctl enable gui/502/com.apple.knowledge-agent
launchctl enable gui/502/com.apple.intelligencecontextd
launchctl enable gui/502/com.apple.intelligenceflowd
launchctl enable gui/502/com.apple.knowledgeconstructiond
launchctl enable gui/502/com.apple.intelligencetasksd
launchctl enable gui/502/com.apple.generativeexperiencesd
launchctl enable gui/502/com.apple.visualintelligenced
```
