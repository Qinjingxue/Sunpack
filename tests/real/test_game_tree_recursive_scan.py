import io
import zipfile


def test_game_like_tree_preserves_resource_archives_at_default_authorization(package, tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("internal.txt", "resource payload")
    source = tmp_path / "game.zip"
    with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("graphics/resources.zip", inner.getvalue())
        archive.writestr("graphics/texture.bin", b"texture data" * 16_384)
        archive.writestr("sound/music.bin", b"audio data" * 16_384)

    output = tmp_path / "protected"
    report = package.json("extract", "-r", "*", "-nf", "-o", output, source)
    assert report["summary"]["success_count"] == 1, report
    assert (output / "game/graphics/resources.zip").read_bytes() == inner.getvalue()
    assert not list(output.rglob("internal.txt"))

    package.configure(recursive_authorization={"enabled": False})
    output = tmp_path / "unrestricted"
    report = package.json("extract", "-r", "*", "-nf", "-o", output, source)
    assert report["summary"]["success_count"] == 2, report
    assert next(output.rglob("internal.txt")).read_text() == "resource payload"
