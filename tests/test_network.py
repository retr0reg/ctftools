from ctftool.network import usb


def _report(keycode: int, modifier: int = 0) -> bytes:
    return bytes([modifier, 0x00, keycode, 0, 0, 0, 0, 0])


def test_usb_hid_decode_simple_word():
    # "hi" -> h=0x0b, i=0x0c
    reports = [_report(0x0B), _report(0x0C)]
    assert usb._decode_reports(reports) == "hi"


def test_usb_hid_decode_with_shift_and_flagchars():
    # Type: ICO{ab}
    # I=0x0c+shift, C=0x06+shift, O=0x12+shift, {=0x2f+shift, a, b, }=0x30+shift
    shift = 0x02
    reports = [
        _report(0x0C, shift),  # I
        _report(0x06, shift),  # C
        _report(0x12, shift),  # O
        _report(0x2F, shift),  # {
        _report(0x04),         # a
        _report(0x05),         # b
        _report(0x30, shift),  # }
    ]
    assert usb._decode_reports(reports) == "ICO{ab}"


def test_usb_hid_backspace():
    # type 'a', 'b', backspace, 'c' -> "ac"
    reports = [_report(0x04), _report(0x05), _report(0x2A), _report(0x06)]
    assert usb._decode_reports(reports) == "ac"


def test_usb_hid_ignores_empty_reports():
    reports = [_report(0x04), _report(0x00), _report(0x05)]
    assert usb._decode_reports(reports) == "ab"
