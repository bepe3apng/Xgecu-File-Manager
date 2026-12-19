"""Идентификаторы транспорта в ответе T48 на запрос версии."""
TRANSPORT_QUERY = bytes.fromhex("273b4353") + bytes(28)
RPM4 = b"RMP4"
UART5 = b"URT5"


def transport_signature(reply):
    if len(reply) == 8 and reply[:2] == b"\x27\x00":
        return reply[4:]
    return None
