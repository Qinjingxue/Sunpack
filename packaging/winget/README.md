# WinGet preparation

This directory is local staging for the `Qinjingxue.SunPack` submission. It is
intentionally outside the `manifests/` root used by `microsoft/winget-pkgs`, so a
draft cannot be mistaken for a ready upstream submission.

`v0.5.0` is deliberately not submitted; that release is known to contain bugs.
The first submitted version is `v0.5.1`.

## Package version equals the release tag

The installers are built from the tag (`build_windows.ps1 -Version <tag>`) and
report that value verbatim through Inno Setup's `AppVersion`, so the tag *is* the
version: `v0.5.1` installed from the release writes
`DisplayVersion = v0.5.1` to Add/Remove Programs.

`PackageVersion` therefore carries the tag exactly, `v` prefix included, and the
manifest directory is named `v0.5.1`. `-ReleaseTag` exists only as an explicit
assertion: when supplied it must equal `-Version`, and the script refuses to
generate a manifest where the version and the tag disagree.

Winget strips leading non-digit characters when ordering versions, so `v0.5.1`
sorts as `0.5.1`.

## Preparing a manifest

Run the following from the repository root in PowerShell with GitHub CLI
installed. Change `$tag` to the published release. The command reads the UTC
publication date and both installer digests from the same GitHub release.

```powershell
$tag = "v1.5.5"
$release = gh api "repos/Qinjingxue/Sunpack/releases/tags/$tag" --jq '{
    tag: .tag_name,
    date: .published_at[0:10],
    assets: (.assets | map({key: .name, value: (.digest | sub("^sha256:"; ""))}) | from_entries)
}' | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$release.date) { throw "Missing published release for $tag" }

.\scripts\prepare_winget_manifest.ps1 `
    -Version $tag -ReleaseTag $release.tag -ReleaseDate $release.date `
    -X64Sha256 $release.assets."sunpack-windows-x64-$tag-setup.exe" `
    -Arm64Sha256 $release.assets."sunpack-windows-arm64-$tag-setup.exe"
```

The generator writes three WinGet 1.28.0 manifests under
`packaging/winget/manifests/q/Qinjingxue/SunPack/<version>/` and refuses to
overwrite an existing set unless `-Force` is supplied. The installer manifest
uses the minimum Windows build from `installer/SunPack.iss` (10.0.16299.0).
If you omit `-ReleaseDate`, the generator omits the field. The default locale
links to the tagged release and the MIT license. Both silent installation
modes use the same Inno Setup switches.

```text
/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-
```

## Product code

`installer/SunPack.iss` pins a single Inno Setup `AppId` for both architectures,
which Inno writes to the uninstall registry key as
`<AppId>_is1` and to Add/Remove Programs as the product code:

```text
{9E8C73E5-C540-4E68-93E0-1FBAAFB89713}_is1
```

The generated installer manifest declares that value both as the installer
`ProductCode` and inside each `AppsAndFeaturesEntries` entry, because winget
reads product codes from both places. The value must stay quoted in YAML: a bare
leading `{` parses as a flow mapping instead of a string.

## Validation

Validate the complete manifest set before submitting it. On a Windows test
machine with local manifests enabled, install from the same directory and
check the version against the release tag.

```powershell
$manifest = ".\packaging\winget\manifests\q\Qinjingxue\SunPack\$tag"
.\scripts\validate_winget_manifest.ps1 -ManifestRoot $manifest
if ($LASTEXITCODE -ne 0) { throw "Manifest validation failed" }
winget install --manifest $manifest
if ($LASTEXITCODE -ne 0) { throw "Installation failed" }
& "$env:ProgramFiles\SunPack\bin\sunpack.exe" version
```

Submit only the three manifest files for one package version to
`microsoft/winget-pkgs`.
