import base64

from ctftool.heuristics import router
from ctftool.heuristics.features import extract


def test_features_detect_base64():
    f = extract(base64.b64encode(b"hello world this is a test").decode())
    assert f.is_base64
    assert not f.is_binary


def test_features_detect_hex():
    f = extract(b"deadbeefcafe".hex() if False else "deadbeefcafe")
    assert f.is_hex


def test_router_decodes_base64_flag():
    blob = base64.b64encode(b"ICO{base64_layer}").decode()
    res = router.route(blob)
    assert res.solved
    assert res.flag == "ICO{base64_layer}"
    assert "base64" in [s.decoder for s in res.chain]


def test_router_chains_base64_then_hex():
    inner = b"ICO{nested_decode}".hex().encode()
    blob = base64.b64encode(inner).decode()
    res = router.route(blob)
    assert res.solved
    assert res.flag == "ICO{nested_decode}"
    decoders = [s.decoder for s in res.chain]
    assert decoders[0] == "base64" and "hex" in decoders


def test_router_morse():
    # "SOS" in morse
    res = router.route("... --- ...")
    assert res.final.decode().strip().startswith("SOS") or b"SOS" in res.final


def test_rank_guesses_top_is_base64():
    guesses = router.rank_guesses(base64.b64encode(b"some longer payload here").decode())
    assert guesses[0].name == "base64"


def test_direct_flag_found():
    res = router.route("prefix ICO{already_here} suffix")
    assert res.solved and res.flag == "ICO{already_here}"
