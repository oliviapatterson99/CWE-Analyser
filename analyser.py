# Scoring system for total risk of a CWE
# Individual scores for consequences, detection, mitigation and likelihood of exploit scaled to /10
# Final score combining these

SCORE_MAP = {
        "High": 3,
        "Medium": 2,
        "Moderate": 2,
        "Defense in Depth": 2,
        "Opportunistic": 2,
        "SOAR Partial": 2,
        "Low": 1,
        "Limited": 1,
}

MAX_CONSEQUENCES = 6 # max consequences for 1 cwe in dataset

def detection_score(cwe):
    # get methods for cwe
    methods = cwe.get("detection_methods", [])

    # return 0 if no detection methods
    if not methods:
        return 0

    total = 0 # total score
    count = 0 # number of methods

    # for each method: add score to total and increment count
    for method in methods:
        eff = method.get("effectiveness")
        if eff in SCORE_MAP:
            total += SCORE_MAP[eff]
        else:
            total += 1.5 # missing effectiveness gets 1.5 default score
        count += 1

    # average the score and scale it to /10
    avg = total / count
    return (avg / 3) * 10

# Note: same logic as above
def mitigation_score(cwe):
    mitigations = cwe.get("potential_mitigations", [])

    if not mitigations:
        return 0

    total = 0
    count = 0

    for mitigation in mitigations:
        eff = mitigation.get("effectiveness")
        if eff in SCORE_MAP:
            total += SCORE_MAP[eff]
        else:
            total += 1.5
        count += 1

    avg = total / count
    return (avg / 3) * 10

# One rating per cwe so we use that to get the score and scale to /10
def likelihood_of_exploit_score(cwe):
    loe = cwe.get("likelihood_of_exploit")
    score = SCORE_MAP.get(loe, 0)

    return (score / 3) * 10

# Consequences do not have qualitative ratings so we use the number of consequences for that cwe
# We use the max consequences in dataset to scale to /10
def consequence_score(cwe):
    count = len(cwe.get("common_consequences", []))

    return (count / MAX_CONSEQUENCES) * 10

# Final risk analysis
def risk_score(cwe):
    loe_score = likelihood_of_exploit_score(cwe)
    cons_score = consequence_score(cwe)
    det_score = detection_score(cwe)
    mit_score = mitigation_score(cwe)

    # Raw score can be between -20 and +20
    raw_score = loe_score + cons_score - det_score - mit_score

    # Add 20 to make it 0-40 then scale to /10
    scaled_score = ((raw_score + 20) / 40) * 10

    return {
        "id": cwe["id"],
        "name": cwe["name"],
        "risk_score": round(scaled_score, 2),
        "loe_score": round(loe_score, 2),
        "consequence_score": round(cons_score, 2),
        "detection_score": round(det_score, 2),
        "mitigation_score": round(mit_score, 2)
    }