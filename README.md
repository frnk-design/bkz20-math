# BKZ-20 et Hidden Number Problem (HNP)

Exercice pédagogique de cryptographie mathématique, réalisé le 20 décembre 2026.
Toutes les clés et signatures sont **factices** (générées localement avec des seeds).
Aucun portefeuille réel, aucune transaction, aucun fonds.

## Le problème

On simule des signatures Schnorr/BIP-340 sur secp256k1 dont le nonce `k_i`
a ses **6 bits faibles fixés** :

```text
k_i ≡ 1 (mod 64)
```

Chaque signature donne une équation modulaire :

```text
s_i = k_i + e_i · d   (mod N)
```

où `d` est la clé secrète factice, `e_i` le challenge public et `N` l'ordre
de la courbe. En écrivant `k_i = 64 · x_i + 1`, on obtient :

```text
64 · x_i ≡ s_i − 1 − e_i · d   (mod N)
```

Les inconnues `x_i` sont plus petites que `N/64` : c'est un
**Hidden Number Problem**. On construit un réseau (lattice) dont un vecteur
court encode `d` et les `x_i`, puis on le réduit avec LLL ou BKZ.

## Pourquoi BKZ-20 réussit là où LLL échoue

- **LLL** réduit la base avec des blocs de taille 2 : rapide, mais approximation grossière.
- **BKZ-β** réduit des blocs de taille β (ici β = 20) avec un oracle SVP exact
  sur chaque bloc : base plus orthogonale, vecteur court trouvé plus souvent.
- Le prix : le temps de calcul croît vite avec β.

## Résultats mesurés (fuite de 6 bits par signature)

Minimum théorique : environ `256 / 6 ≈ 43` signatures.

| Signatures | LLL | BKZ-20 | BKZ-30 |
|-----------:|:---:|:------:|:------:|
| 43 | échec (5/5 seeds) | 1/5 | 1/5 |
| 45 | échec | 1/5 | 5/5 |
| 48 | échec | **5/5** | 5/5 |
| 49 | échec | **5/5** | 5/5 |
| 50 | 1/5 | 5/5 | 5/5 |
| 55 | 3/5 | 5/5 | 5/5 |

Exemple vérifié sur Kali (seed 123456) :

```text
49 signatures + LLL    : False
49 signatures + BKZ-20 : True
d OK ? True
k OK ? True
```

Conclusion : BKZ-20 abaisse le seuil pratique de récupération
de ~55 signatures (LLL irrégulier) à **48 signatures** sur les 5 seeds testées.

## Fichiers

- `solution_hnp_bkz.py` — génération des signatures factices, construction du
  réseau HNP, réduction LLL/BKZ, extraction et vérification de `d` et des `k_i`.
- `seuils_lll_bkz.py` — balayage automatique des seuils (seeds × nombre de signatures).
- `resultats_seuils.txt` — résultats bruts du balayage.

## Lancer

```bash
python3 -m venv venv
./venv/bin/pip install fpylll
./venv/bin/python solution_hnp_bkz.py
```

## Limites honnêtes

- La fuite de 6 bits est **artificielle** : un vrai portefeuille avec un nonce
  RFC6979 correct ne fuit rien, et cette attaque ne s'applique pas.
- Avec une fuite de 1 ou 2 bits, LLL, BKZ-20 et BKZ-30 échouent aux tailles testées.
- Sans fuite, secp256k1/BIP-340 reste hors de portée : BKZ ne casse pas la courbe,
  il exploite uniquement l'information qui fuit.
