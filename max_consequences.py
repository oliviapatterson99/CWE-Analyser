from parser import load_cwe_data

# get no. consequences for each cwe, update max when needed, print max
def get_max_consequences(cwes):
    max_cons = 0

    for cwe in cwes:
        count = len(cwe.get("common_consequences", []))

        if count > max_cons:
            max_cons = count

    print("Max consequences:", max_cons)

cwes = load_cwe_data()
get_max_consequences(cwes)