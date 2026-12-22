import random, hashlib, time, os
from fpylll import IntegerMatrix, LLL, BKZ

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def add(A, B):
    if A is None: return B
    if B is None: return A
    x1, y1 = A; x2, y2 = B
    if x1 == x2 and (y1 + y2) % P == 0: return None
    lam = (3*x1*x1) * pow(2*y1, -1, P) % P if A == B else (y2-y1) * pow((x2-x1) % P, -1, P) % P
    x3 = (lam*lam - x1 - x2) % P
    return x3, (lam*(x1-x3) - y1) % P

def mul(k, Pt=G):
    R = None; Q = Pt
    while k:
        if k & 1: R = add(R, Q)
        Q = add(Q, Q); k >>= 1
    return R

def tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()

def b32(x): return x.to_bytes(32, "big")

rng = random.Random(340064)
while True:
    d = rng.randrange(1, N); Pub = mul(d)
    if Pub[1] % 2 == 0: break

sigs = []; ks = []
while len(sigs) < 55:
    u = rng.getrandbits(250); k = 64*u + 1
    if k >= N: continue
    R = mul(k)
    if R[1] % 2: continue
    msg = f"message {len(sigs)+1}".encode()
    e = int.from_bytes(tagged("BIP0340/challenge", b32(R[0]) + b32(Pub[0]) + msg), "big") % N
    s = (k + e*d) % N
    sigs.append((e, s)); ks.append(k)

m = len(sigs); B = 1 << 249; center = B; inv64 = pow(64, -1, N)
ep = [(-inv64*e) % N for e, s in sigs]
c  = [(inv64*(s-1) - center) % N for e, s in sigs]

# Embedding Kannan scalé par N, dimension m+2
rows = []
for i in range(m):
    row = [0]*(m+2); row[i] = N*N; rows.append(row)
rows.append([N*ep[i] for i in range(m)] + [B, 0])
rows.append([N*c[i]  for i in range(m)] + [0, N*B])
A = IntegerMatrix.from_matrix(rows)

block = int(os.environ.get("BKZ_BLOCK", "20"))
t0 = time.time(); LLL.reduction(A)
if block > 0:
    BKZ.reduction(A, BKZ.Param(block_size=block))
print("LLL+BKZ-%d %.2fs" % (block, time.time()-t0))

d_rec = None
for r in range(m+2):
    if abs(A[r, m+1]) == N*B and A[r, m] % B == 0:
        sign = 1 if A[r, m+1] > 0 else -1
        cand = ((A[r, m]//B)//sign) % N
        if mul(cand)[0] == Pub[0]:
            d_rec = cand; break

k_rec = [(s - e*d_rec) % N for e, s in sigs] if d_rec else []
print("Pub.x =", hex(Pub[0]))
print("d     =", hex(d))
print("d_rec =", hex(d_rec) if d_rec else None)
print("d OK ?", d_rec == d)
print("k OK ?", k_rec == ks)
print("tous k_rec % 64 == 1 ?", all(k % 64 == 1 for k in k_rec))
