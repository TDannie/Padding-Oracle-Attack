import socket
import sys

BLOCK = 16

class Oracle:
    def __init__(self, host, port, timeout=10):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = None
        self.data = None

    def open(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect((self.host, self.port))
        line = s.recv(4096).decode().strip()
        self.data = bytes.fromhex(line)
        self.sock = s
        return self.data

    def send(self, payload):
        if not self.sock:
            raise RuntimeError("not connected")
        self.sock.sendall(payload.hex().encode() + b"\n")
        return self.sock.recv(1024).decode().strip()

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except:
                pass
            self.sock = None

def show(name, b):
    print(name + ":", b.hex())
    print(" ".join(f"{x:02x}" for x in b))

def guess_byte(oracle, iv_block, cblock, prev_block, byte_pos, known):
    pad = BLOCK - byte_pos
    print(f"\nattack byte {byte_pos} (pad {pad})")
    mod = bytearray(prev_block)

    for i in range(byte_pos + 1, BLOCK):
        mod[i] = known[i] ^ pad

    tries = 0
    for g in range(256):
        tries += 1
        mod[byte_pos] = g
        test = bytes(mod) + cblock
        try:
            resp = oracle.send(iv_block + test)
        except Exception:
            continue

        if "valid" in (resp or "").lower():
            d = g ^ pad
            p = d ^ prev_block[byte_pos]
            print(f"guess=0x{g:02x}")
            print(f"D2[{byte_pos}]=0x{d:02x}  P2[{byte_pos}]=0x{p:02x}")
            return d, p, tries

    print(f"no byte found at {byte_pos} after {tries} tries")
    return None, None, tries

def crack_block(oracle, iv_block, cblock, prev_block, n):
    d2 = bytearray(BLOCK)
    p2 = bytearray(BLOCK)
    total = 0

    print(f"\nDecrypt block {n}")
    show("C", cblock)
    show("Prev", prev_block)

    for bpos in range(BLOCK - 1, -1, -1):
        d, p, t = guess_byte(oracle, iv_block, cblock, prev_block, bpos, d2)
        total += t
        if d is None:
            d2[bpos] = 0
            p2[bpos] = 0
            print(f"error: byte {bpos} not recovered")
        else:
            d2[bpos] = d
            p2[bpos] = p

    print("\nblock done")
    show("D2", bytes(d2))
    show("P2", bytes(p2))
    print("tries:", total)
    return bytes(p2)

def main():
    host = "10.9.0.80"
    port = 5000

    print("target:", host, port)

    try:
        o = Oracle(host, port)
        banner = o.open()
        print("got banner, len =", len(banner))

        if not banner or len(banner) < BLOCK * 2:
            print("banner too short")
            o.close()
            return

        iv = banner[0:BLOCK]
        blocks = []
        for i in range(BLOCK, len(banner), BLOCK):
            blocks.append(banner[i:i+BLOCK])

        show("IV", iv)
        for i,blk in enumerate(blocks, start=1):
            show(f"C{i}", blk)

        recovered = []
        for i,blk in enumerate(blocks):
            prev = iv if i == 0 else blocks[i-1]
            p = crack_block(o, iv, blk, prev, i+1)
            recovered.append(p)

        full = b"".join(recovered)

        if full:
            pad = full[-1]
            if 1 <= pad <= BLOCK and all(x == pad for x in full[-pad:]):
                print("padding found, removing", pad)
                full = full[:-pad]

        print("\nresult (hex):", full.hex())
        print("ascii:", full.decode("ascii"))


        o.close()

    except Exception as e:
        print("error:", e)
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
