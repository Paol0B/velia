# Resources from win-app

Origin: ProtonVPN win-app, commit `bd8380fe92c2b07f07ee6e48858307f12780fcb9`, path `src/Client/Common/ProtonVPN.Client.Common.UI/`, licence GPL-3.0-or-later.

- Colours (`qml/Theme.qml`): `Styles/Colors.xaml` (71 keys, light and dark theme); profile colours: `Styles/Converters.xaml`; fixed colours and text variants: computed, no value copied from other files.
- Flags (`assets/flags/*.svg`, 251 files): `Assets/Flags/*.svg`, with an origin comment at the top of each file.
- Icons (`assets/icons/*.svg`, 29 files), from `Assets/Icons/PathIcons/`, geometry of `IconGeometry16` (or `IconGeometry24`):

| Icon | Origin class | viewBox |
|---|---|---|
| `arrow-down` | `ArrowDownLine.cs` | 0 0 16 16 |
| `arrow-up` | `ArrowUpLine.cs` | 0 0 16 16 |
| `bolt` | `Bolt.cs` | 0 0 16 16 |
| `chevron-down` | `ChevronDown.cs` | 0 0 16 16 |
| `chevron-left` | `ChevronRight.cs`, mirrored horizontally | 0 0 16 16 |
| `chevron-right` | `ChevronRight.cs` | 0 0 16 16 |
| `chevrons-left` | `ChevronsLeft.cs` | 0 0 16 16 |
| `chevrons-right` | `ChevronsRight.cs` | 0 0 16 16 |
| `clock` | `Clock.cs` | 0 0 16 16 |
| `cross` | `Cross.cs` | 0 0 16 16 |
| `error` | `ExclamationCircleFilled.cs` | 0 0 16 16 |
| `globe` | `Globe.cs` | 0 0 16 16 |
| `info` | `InfoCircle.cs` | 0 0 16 16 |
| `lock` | `Lock.cs` | 0 0 16 16 |
| `magnifier` | `Magnifier.cs` | 0 0 16 16 |
| `p2p` | `ArrowRightArrowLeft.cs` | 0 0 16 16 |
| `pin` | `PinAngled.cs` | 0 0 16 16 |
| `pin-filled` | `PinAngledFilled.cs` | 0 0 16 16 |
| `pin-slash` | `PinAngledSlash.cs` | 0 0 16 16 |
| `port` | `ArrowRightArrowLeft.cs` | 0 0 16 16 |
| `secure-core` | `LockLayers.cs` | 0 0 16 16 |
| `servers` | `Servers.cs` | 0 0 16 16 |
| `shield` | `Shield.cs` | 0 0 16 16 |
| `smart-routing` | `Globe.cs` | 0 0 16 16 |
| `split` | `UsersMerge.cs` | 0 0 16 16 |
| `streaming` | `Tv.cs` | 0 0 16 16 |
| `tor` | `BrandTor.cs` | 0 0 16 16 |
| `user` | `User.cs` | 0 0 16 16 |
| `warning` | `ExclamationTriangleFilled.cs` | 0 0 16 16 |
| `wrench` | `Wrench.cs` | 0 0 16 16 |

Notes: `p2p`, `smart-routing` and `tor` come from the symbols of the server rows (`Styles/Controls/ConnectionRowStyles.xaml`, `Main/Home/Card/ConnectionCardComponentView.xaml`). `secure-core` and `streaming` have no row symbol: they come from the symbols of the upsell pages (`Dialogs/Upsell/Features/SecureCoreUpsellFeaturePageView.xaml`, `StreamingUpsellFeaturePageView.xaml`). `arrow-down` and `arrow-up` come from `Main/Home/Details/Connection/SpeedChartComponentView.xaml`.
- Map (`assets/map/world.json`, generated): `Assets/Map/Data/Map.geojson` and `MapDisputedAreas.geojson`, projected with `velia_core::geo::project` (`land`: everything; `features`: one path per feature of `Map.geojson`, in the same order, without the disputed areas), simplified (tolerance 1.0 units, minimum area 12) by `crates/velia-mapgen`. To regenerate it: `cargo run -p velia-mapgen -- --geojson <Map.geojson> --disputed <MapDisputedAreas.geojson> --out crates/velia/assets/map/world.json`.
- Profile icons (`assets/profiles/<category>-<colour>.svg`, 66 files, 11 categories × 6 colours): `Assets/Icons/Profiles/<Category>ProfileIcon.xaml`, with the brushes of `Styles/Converters.xaml` (`ProfileColorToBrushConverter`, `ProfileColorToDarkColorConverter`, `ProfileColorToLightColorConverter`, the parameter is the opacity), `viewBox` 0 0 36 24, licence GPL-3.0-or-later. Up to 6 linear gradients per file (`Browsing`). `terminal` has no file in win-app (its converter uses `DefaultProfileIcon`, which is not converted): `ProfileIcon.qml` keeps for it the Breeze icon `utilities-terminal-symbolic`.
- Manrope font (`assets/fonts/Manrope[wght].ttf`, `OFL.txt`): https://github.com/google/fonts/tree/main/ofl/manrope (The Manrope Project Authors), licence SIL OFL-1.1, loaded by `Theme.qml` with `FontLoader` from `qrc:/velia/fonts/Manrope.ttf`.
