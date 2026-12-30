import wireseq


def test_package_importable() -> None:
    assert isinstance(wireseq.__version__, str)


def test_public_exports() -> None:
    # The M1 public surface: Capture plus the seed protocols.
    from wireseq import DNS, ETH, IP, TCP, UDP, Capture

    assert Capture is wireseq.capture.Capture
    for proto in (DNS, ETH, IP, TCP, UDP):
        assert proto._proto_  # a real protocol class, not a stray import

    assert set(wireseq.__all__) == {"Capture", "DNS", "ETH", "IP", "TCP", "UDP", "__version__"}
