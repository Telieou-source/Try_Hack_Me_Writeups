from itertools import product

R = {"none": .7, "light": .2, "heavy": .1}
M = {"none": {"yes": .4, "no": .6},
     "light": {"yes": .2, "no": .8},
     "heavy": {"yes": .1, "no": .9}}
T = {("none", "yes"): .8, ("none", "no"): .9,
     ("light", "yes"): .6, ("light", "no"): .7,
     ("heavy", "yes"): .4, ("heavy", "no"): .5}   # P(on time | rain, maint)
A = {"on time": .9, "delayed": .6}                # P(attend | train)


def joint(r, m, t, a):
    """Joint probability = product of each node given its parents."""
    pt = T[(r, m)] if t == "on time" else 1 - T[(r, m)]
    pa = A[t] if a == "attend" else 1 - A[t]
    return R[r] * M[r][m] * pt * pa


def query(var, ev):
    """Inference by enumeration: sum over hidden vars, then normalize (alpha)."""
    names = ["rain", "maint", "train", "appt"]
    dist = {}
    for w in product(R, ["yes", "no"], ["on time", "delayed"], ["attend", "miss"]):
        d = dict(zip(names, w))
        if all(d[k] == v for k, v in ev.items()):
            dist[d[var]] = dist.get(d[var], 0) + joint(*w)
    s = sum(dist.values())
    return {k: round(v / s, 4) for k, v in dist.items()}


print("P(none,no,on time,attend) =", round(joint("none", "no", "on time", "attend"), 4))
print("P(none,no,on time,miss)   =", round(joint("none", "no", "on time", "miss"), 4))
print("Rain  | train delayed:      ", query("rain", {"train": "delayed"}))
print("Maint | train delayed:      ", query("maint", {"train": "delayed"}))
print("Maint | delayed, heavy:     ", query("maint", {"train": "delayed", "rain": "heavy"}))
print("Appt  | delayed, heavy:     ", query("appt", {"train": "delayed", "rain": "heavy"}))
