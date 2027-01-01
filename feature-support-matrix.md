# Bose feature support by product

Source: opt-in usage statistics of the Bose Home Assistant integration. A "feature" is an endpoint the speaker lists in `/system/capabilities`; each speaker counts once, with its most recent report.

**Legend**

- ✅ reported by speakers on the newest firmware seen for that product
- 🕘 reported only by speakers on older firmware (gone from the newest firmware)
- empty: not reported

A few speakers send an incomplete list, so ✅ means at least 90 % of the speakers on the newest firmware; the lowest share in the table is 94 %. No cell falls between 0 % and 90 %.

## API groups

Endpoints supported on the newest firmware, out of all endpoints seen in that group. ✅ means all of them, 🕘 means older firmware only.

| API group | Endpoints | Soundbar 500 | Soundbar 550 | Soundbar 700 | Soundbar 850 | Smart Soundbar | Smart Soundbar 300 | Smart Soundbar 600 | Smart Soundbar 900 | Smart Ultra Soundbar | Ultra Soundbar | LS Ultra Soundbar | Home Speaker 300 | Home Speaker 450 | Home Speaker 500 | Smart Speaker 500 | Portable Home Speaker | Portable Smart Speaker | LS Ultra Speaker | Music Amplifier |
|---|--:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `A4VDeviceController` | 12 | ✅ | ✅ | ✅ | 7/12 | ✅ | ✅ | ✅ | ✅ | ✅ | 7/12 |  |  |  |  |  |  |  |  |  |
| `AccessoryOtaCoord` | 1 |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | 10 |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEACommon` | 3 |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEAUnicastSink` | 3 |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEAUnicastSource` | 5 |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `Bluetooth` | 1 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `/bluetooth/LE/GATTDbDetails` | 1 |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `CAPS` | 24 | 21/24 | 21/24 | 21/24 | 16/24 | 21/24 | 21/24 | 21/24 | 21/24 | 21/24 | 16/24 | 20/24 | 20/24 | 20/24 | 20/24 | 20/24 | 20/24 | 20/24 | 20/24 | 20/24 |
| `Cast` | 3 | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ConfigKeyService` | 6 |  | 🕘 |  |  |  |  |  |  | 🕘 |  |  |  |  |  |  |  |  |  |  |
| `Demo` | 3 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `DFService` | 2 | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `/featureFlag` | 3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 |
| `FrontDoor` | 4 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Grouping` | 6 | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `HomeKit` | 1 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Lightbar` | 1 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `MSSService` | 4 |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `Network` | 14 | ✅ | ✅ | ✅ | 5/14 | ✅ | ✅ | ✅ | ✅ | ✅ | 5/14 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `OperModeSelector` | 1 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| `OTAAccessorySwUpdate` | 1 |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `Passport` | 1 | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `PaulieUpdateCoord` | 1 |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `ProductActivation` | 3 | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | 57 | 36/57 | 37/57 | 36/57 | 37/57 | 37/57 | 35/57 | 37/57 | 37/57 | 38/57 | 38/57 | 38/57 | 15/57 | 15/57 | 17/57 | 17/57 | 17/57 | 17/57 | 26/57 | 20/57 |
| `Quickset` | 3 | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `RemoteCommunication` | 2 | ✅ |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `SASS` | 7 | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `TestGroup` | 2 | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Unknown` | 16 | 12/16 | 12/16 | 12/16 | 3/16 | 12/16 | 12/16 | 12/16 | 12/16 | 12/16 | 3/16 | 9/16 | 7/16 | 7/16 | 7/16 | 7/16 | 7/16 | 7/16 | 9/16 | 6/16 |
| `Update` | 1 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `VFE` | 3 | ✅ |  | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| `VideoManager` | 4 | ✅ |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `Voice` | 7 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `VoicePromptsService` | 3 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ | ✅ |  |  |
| `WanStatusNotify` | 1 | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Endpoints

| API group | Endpoint | Soundbar 500 | Soundbar 550 | Soundbar 700 | Soundbar 850 | Smart Soundbar | Smart Soundbar 300 | Smart Soundbar 600 | Smart Soundbar 900 | Smart Ultra Soundbar | Ultra Soundbar | LS Ultra Soundbar | Home Speaker 300 | Home Speaker 450 | Home Speaker 500 | Smart Speaker 500 | Portable Home Speaker | Portable Smart Speaker | LS Ultra Speaker | Music Amplifier |
|---|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `A4VDeviceController` | `/device/assumed/sources` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/assumed/TVs` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/configure` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/configure/cableInfo` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/configuredDevices` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/input/select` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/peripheral/channel` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/peripheral/channel/delta` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/peripheral/launch` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/peripheral/power` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/remove` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `A4VDeviceController` | `/device/setup` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `AccessoryOtaCoord` | `/accessory/update/smart/status` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | `/BLEABroadcastAssistance/bassAddHandoverSource` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | `/BLEABroadcastAssistance/bassAddSource` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | `/BLEABroadcastAssistance/bassRemoveHandoverSource` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | `/BLEABroadcastAssistance/bassRemoveSource` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | `/BLEABroadcastAssistance/broadcastSourceScanResult` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | `/BLEABroadcastAssistance/connectBroadcastSink` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | `/BLEABroadcastAssistance/disconnectBroadcastSink` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | `/BLEABroadcastAssistance/paSyncState` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | `/BLEABroadcastAssistance/StartSyncAndPlayBroadcastAudio` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEABroadcastAssistance` | `/BLEABroadcastAssistance/StopSyncAndBroadcastAudio` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEACommon` | `/BLEACommon/LeAudioMode` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEACommon` | `/BLEACommon/TMAPClientRemoteSupportedRole` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEACommon` | `/bluetooth/stack/version` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEAUnicastSink` | `/BLEAUnicastSink/adv` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEAUnicastSink` | `/BLEAUnicastSink/listBondDevice` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEAUnicastSink` | `/BLEAUnicastSink/pair` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEAUnicastSource` | `/BLEAUnicastSink/remove` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEAUnicastSource` | `/BLEAUnicastSource/source/listBondDevice` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEAUnicastSource` | `/BLEAUnicastSource/source/pair` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEAUnicastSource` | `/BLEAUnicastSource/source/pairStatus` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `BLEAUnicastSource` | `/BLEAUnicastSource/source/remove` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `Bluetooth` | `/bluetooth/source/profileStatus` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `/bluetooth/LE/GATTDbDetails` | `/bluetooth/LE/GATTDbDetails` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `CAPS` | `/addZoneSlave` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/audio/rebroadcastLatency/mode` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `CAPS` | `/audio/volume` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/audio/volume/decrement` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/audio/volume/increment` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/audio/zone` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/audio/zone/control` |  |  | 🕘 |  |  | 🕘 |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `CAPS` | `/audio/zone/version` |  |  | 🕘 |  |  | 🕘 |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `CAPS` | `/content/move` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/content/nowPlaying` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/content/nowPlaying/favorite` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/content/nowPlaying/rating` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/content/nowPlaying/repeat` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/content/nowPlaying/shuffle` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/content/playbackRequest` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/content/selectLastSource` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/content/selectLastStreamingSource` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/content/transportControl` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/getZone` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/removeZoneSlave` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/setZone` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/startDiscoveryAdvertisement` |  |  | 🕘 |  | 🕘 | 🕘 |  |  | 🕘 |  |  | 🕘 |  |  |  | 🕘 |  |  | 🕘 |
| `CAPS` | `/system/sources` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CAPS` | `/system/sources/status` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Cast` | `/cast/settings` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Cast` | `/cast/setup` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Cast` | `/cast/teardown` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ConfigKeyService` | `/configkey` |  | 🕘 |  |  |  |  |  |  | 🕘 |  |  |  |  |  |  |  |  |  |  |
| `ConfigKeyService` | `/configkey/all` |  | 🕘 |  |  |  |  |  |  | 🕘 |  |  |  |  |  |  |  |  |  |  |
| `ConfigKeyService` | `/configkey/forcefetch` |  | 🕘 |  |  |  |  |  |  | 🕘 |  |  |  |  |  |  |  |  |  |  |
| `ConfigKeyService` | `/configkey/override` |  | 🕘 |  |  |  |  |  |  | 🕘 |  |  |  |  |  |  |  |  |  |  |
| `ConfigKeyService` | `/configkey/override/clear` |  | 🕘 |  |  |  |  |  |  | 🕘 |  |  |  |  |  |  |  |  |  |  |
| `ConfigKeyService` | `/configkey/updated` |  | 🕘 |  |  |  |  |  |  | 🕘 |  |  |  |  |  |  |  |  |  |  |
| `Demo` | `/demo` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Demo` | `/demo/chimes` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Demo` | `/demo/keyConfig` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `DFService` | `/dfservice/diagitemregistration` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `DFService` | `/dfservice/upload` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `/featureFlag` | `/featureFlag/APServer` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `/featureFlag` | `/featureFlag/bluetooth` |  |  | 🕘 |  | 🕘 | 🕘 |  |  | 🕘 |  |  | 🕘 |  |  |  | 🕘 |  |  | 🕘 |
| `/featureFlag` | `/featureFlag/diagfileservice` |  |  | 🕘 |  | 🕘 | 🕘 |  |  | 🕘 |  |  | 🕘 |  |  |  | 🕘 |  |  | 🕘 |
| `FrontDoor` | `/network/ping` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `FrontDoor` | `/subscription` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `FrontDoor` | `/system/capabilities` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `FrontDoor` | `/system/passportAccountInfo` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Grouping` | `/grouping/activeGroups` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Grouping` | `/grouping/activeGroups/invite` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Grouping` | `/grouping/activeGroups/leave` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Grouping` | `/grouping/activeGroups/productStatus` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Grouping` | `/grouping/activeGroups/status` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Grouping` | `/grouping/masterRequest` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `HomeKit` | `/homekit/info` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Lightbar` | `/ui/lightbar` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `MSSService` | `/proxy/accessories/irll` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `MSSService` | `/setup/accessories` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `MSSService` | `/setup/accessPoint` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `MSSService` | `/setup/additionalSpeakers` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `Network` | `/network/router` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/status` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/trafficControl` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/ap` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/apAutoUsage` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/aps` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/apUsage` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/fwdActiveProfile` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/lease` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/profile` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/siteScan` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/stationUsage` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/status` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Network` | `/network/wifi/submitProfile` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `OperModeSelector` | `/operationalModeState` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| `OTAAccessorySwUpdate` | `/accessory/update/smart/urlQuery` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `Passport` | `/cloudSync` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `PaulieUpdateCoord` | `/accessory/update/simple/status` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `ProductActivation` | `/system/activated` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductActivation` | `/system/authentication` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductActivation` | `/system/challenge` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/accessories` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  | ✅ |
| `ProductController` | `/accessories/playTones` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/adaptiq` | ✅ |  | ✅ | ✅ |  |  |  | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/adaptiq/capture` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/adaptiq/schema` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/adaptiq/transfer` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/autoVolume` |  |  |  |  |  |  |  |  | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/avSync` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/balance` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |  |
| `ProductController` | `/audio/bass` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/audio/center` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/contentType` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/dialogBoost` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/dualMonoSelect` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/eqSelect` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  | ✅ |  |
| `ProductController` | `/audio/format` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  | ✅ |  |
| `ProductController` | `/audio/gainOffset` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/height` |  | ✅ |  | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  | ✅ |  |
| `ProductController` | `/audio/midrange` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ | ✅ |
| `ProductController` | `/audio/mode` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/mountOrientation` |  | ✅ |  |  | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/subwooferGain` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  | ✅ | ✅ |
| `ProductController` | `/audio/subwooferPolarity` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  | ✅ |
| `ProductController` | `/audio/surround` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/surroundDelay` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/systemSurroundLevel` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/audio/treble` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/audio/upmixerSelect` |  |  |  | ✅ |  |  |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/cec` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/clock` |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ | ✅ |  |  |  |  |
| `ProductController` | `/dfservice/upload/trigger` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `ProductController` | `/injectKey` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/intent` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `ProductController` | `/product/bootMode` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |  |
| `ProductController` | `/product/futureBootMode` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |  |
| `ProductController` | `/remote/extendedBacklight` | ✅ |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/system/battery` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ | ✅ |  |  |
| `ProductController` | `/system/buttonEvent` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/event` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ | ✅ |  |  |
| `ProductController` | `/system/factorydefault` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/feedback` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `ProductController` | `/system/info` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/language` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/power/control` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/power/macro` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `ProductController` | `/system/power/mode/opticalAutoWake` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  | ✅ |
| `ProductController` | `/system/power/mode/tvAudioPriority` |  | ✅ |  |  | ✅ |  | ✅ |  | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |
| `ProductController` | `/system/power/timeouts` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  | ✅ |  |
| `ProductController` | `/system/productName` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/productSettings` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/reset` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/setup` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/state` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/timeZone` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/system/update/start` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProductController` | `/ui/alive` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ |
| `ProductController` | `/ui/lcd/brightness` |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ | ✅ |  |  |  |  |
| `Quickset` | `/remote/integration` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `Quickset` | `/remote/integration/brandList` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `Quickset` | `/remote/integration/directEntry` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `RemoteCommunication` | `/demo/remoteBacklight` | ✅ |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `RemoteCommunication` | `/remote` | ✅ |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `SASS` | `/sass/error` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `SASS` | `/sass/frontingRequest` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `SASS` | `/sass/playRequest` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `SASS` | `/sass/sassToggle` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `SASS` | `/sass/stopAll` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `SASS` | `/sass/stopRequest` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `SASS` | `/sass/streamStatus` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `TestGroup` | `dfservice/gettysburg_address_filepath` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `TestGroup` | `dfservice/luckiest_man_payload` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Unknown` | `/accessories/irll` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `Unknown` | `/device/test/injectPrimitive/channel` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `Unknown` | `/device/test/injectPrimitive/channelDelta` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `Unknown` | `/device/test/injectPrimitive/input` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `Unknown` | `/device/test/injectPrimitive/peripheralPower` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |  |
| `Unknown` | `/devicecontroller/executemacro` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |  |  |  |  |  |  |  |
| `Unknown` | `/frontdoor/introspect` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Unknown` | `/grouping/introspect` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Unknown` | `/p2j/action` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |  |
| `Unknown` | `/product/challenge` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Unknown` | `/productDiscovery/info` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Unknown` | `/proxy/accessories/challenge` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `Unknown` | `/setup/startSelfSetup` |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |  |  |  |  | ✅ |  |
| `Unknown` | `/voice/introspect` |  |  | 🕘 |  | 🕘 | 🕘 |  |  | 🕘 |  |  | 🕘 |  |  |  | 🕘 |  |  | 🕘 |
| `Unknown` | `/xapp/introspect` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Unknown` | `/xapp/status` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Update` | `/system/update/status` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `VFE` | `/vfe/aec/version` | ✅ |  | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| `VFE` | `/vfe/meters` | ✅ |  | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| `VFE` | `/vfe/version` | ✅ |  | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| `VideoManager` | `/remote/integration/tvBrand` | ✅ |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `VideoManager` | `/video/format` | ✅ |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `VideoManager` | `/video/source/hpdDelay` | ✅ |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `VideoManager` | `/video/source/physicalAddressMode` | ✅ |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `Voice` | `/voice/locale` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Voice` | `/voice/localeInfo` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Voice` | `/voice/ready` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Voice` | `/voice/settings` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Voice` | `/voice/setup/cancel` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Voice` | `/voice/setup/start` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `Voice` | `/voice/teardown` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `VoicePromptsService` | `/ui/ttsPrompt` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ | ✅ |  |  |
| `VoicePromptsService` | `/ui/ttsPrompt/supportedLanguages` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ | ✅ |  |  |
| `VoicePromptsService` | `/ui/ttsPrompt/verifyLicense` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ✅ | ✅ |  |  |
| `WanStatusNotify` | `/network/wanStatus` | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
