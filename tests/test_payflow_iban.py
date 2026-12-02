import pytest

from payflow_lab import iban


@pytest.mark.parametrize(
    "value", ["NL91ABNA0417164300", "DE89370400440532013000", "nl91 abna 0417 1643 00"]
)
def test_valid_ibans(value):
    assert iban.is_valid(value)


@pytest.mark.parametrize(
    "value", ["NL92ABNA0417164300", "NL91ABNA041716430", "1234567890123456", ""]
)
def test_invalid_ibans(value):
    assert not iban.is_valid(value)


def test_fingerprint_is_stable_and_hides_the_iban():
    a = iban.fingerprint("NL91 ABNA 0417 1643 00")
    b = iban.fingerprint("NL91ABNA0417164300")
    assert a == b
    assert "0417164300" not in a
