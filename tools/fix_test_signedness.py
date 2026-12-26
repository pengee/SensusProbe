import pathlib

p = pathlib.Path(__file__).resolve().parent.parent / "tools" / "host_test.c"
t = p.read_text()
t = t.replace(
    'CHECK(memcmp(guard, "\\xAA\\xAA\\xAA\\xAA", 4) == 0 && guard[31] == 0xAA,',
    'CHECK(memcmp(guard, "\\xAA\\xAA\\xAA\\xAA", 4) == 0 && (unsigned char)guard[31] == 0xAA,',
)
t = t.replace(
    'CHECK(wguard[0] == 0xAA && wguard[63] == 0xAA,',
    'CHECK((unsigned char)wguard[0] == 0xAA && (unsigned char)wguard[63] == 0xAA,',
)
t = t.replace(
    'CHECK(guard2[0] == 0xAA && guard2[15] == 0xAA,',
    'CHECK((unsigned char)guard2[0] == 0xAA && (unsigned char)guard2[15] == 0xAA,',
)
p.write_text(t)
print("signedness fixed:", t.count("(unsigned char)guard"))
