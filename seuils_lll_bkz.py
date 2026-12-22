import random, hashlib, time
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

def generate(seed, m_max=55):
    rng = random.Random(seed)
    while True:
        d = rng.randrange(1, N); Pub = mul(d)
        if Pub[1] % 2 == 0: break
    sigs = []
    while len(sigs) < m_max:
        u = rng.getrandbits(250); k = 64*u + 1
        if k >= N: continue
        R = mul(k)
        if R[1] % 2: continue
        msg = f"message {len(sigs)+1}".encode()
        e = int.from_bytes(tagged("BIP0340/challenge", b32(R[0]) + b32(Pub[0]) + msg), "big") % N
        s = (k + e*d) % N
        sigs.append((e, s))
    return d, Pub, sigs

def try_recover(d, Pub, sigs, beta):
    """beta = 0 pour LLL seul, sinon BKZ-beta apres LLL. Retourne True si d retrouve."""
    m = len(sigs); B = 1 << 249; inv64 = pow(64, -1, N)
    ep = [(-inv64*e) % N for e, s in sigs]
    c  = [(inv64*(s-1) - B) % N for e, s in sigs]
    rows = []
    for i in range(m):
        row = [0]*(m+2); row[i] = N*N; rows.append(row)
    rows.append([N*ep[i] for i in range(m)] + [B, 0])
    rows.append([N*c[i]  for i in range(m)] + [0, N*B])
    A = IntegerMatrix.from_matrix(rows)
    LLL.reduction(A)
    if beta:
        BKZ.reduction(A, BKZ.Param(block_size=beta))
    for r in range(m+2):
        if abs(A[r, m+1]) == N*B and A[r, m] % B == 0:
            sign = 1 if A[r, m+1] > 0 else -1
            cand = ((A[r, m]//B)//sign) % N
            if cand == d and mul(cand)[0] == Pub[0]:
                return True
    return False

# --- Test automatique des seuils, plusieurs seeds ---
SEEDS = [340064, 123456, 1, 2, 3]
MS = [43, 45, 48, 49, 50, 52, 55]
BETAS = [0, 20, 30]   # 0 = LLL seul

print("seed | m | LLL | BKZ-20 | BKZ-30")
for seed in SEEDS:
    d, Pub, sigs = generate(seed)
    for m in MS:
        t0 = time.time()
        res = [try_recover(d, Pub, sigs[:m], beta) for beta in BETAS]
        print(seed, "|", m, "|", " | ".join(str(r) for r in res),
              "| %.1fs" % (time.time()-t0), flush=True)
print("FINI")
