# win-app compendium

`po/` holds the compendium `compendium/win-app-it.po`: the Italian texts of ProtonVPN win-app, with the win-app key as `msgctxt`. It is used with `msgmerge --compendium`.

It is generated from win-app's `Strings/en-US/Resources.resw` and `Strings/it-IT/Resources.resw` (commit `bd8380fe92c2b07f07ee6e48858307f12780fcb9`, `src/Client/Localization/ProtonVPN.Client.Localization/`): `{n}` becomes `%n+1`, XML entities are decoded, and keys without Italian text are skipped. The conversion script is not in the repository.

Licence: GPL-3.0-or-later, like win-app, with the origin in the file header.
