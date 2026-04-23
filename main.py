from parser import load_cwe_data
from analyser import risk_score


def print_menu():
    print("\n--- PureSecure CWE Risk Analysis ---")
    print("Choose one from the following options:")
    print("1. Find a CWE by ID")
    print("2. Show Top 25 High-Risk CWEs")
    print("3. Exit")


def display_result(result):
    print("\n- Selected CWE -")
    print(f"ID: {result['id']}")
    print(f"Name: {result['name']}")
    print(f"Overall Risk: {result['risk_score']}/10")
    print("\nBreakdown:")
    print(f"  Likelihood of Exploit: {result['loe_score']}/10")
    print(f"  Possible Consequences: {result['consequence_score']}/10")
    print(f"  Detection Effectiveness: {result['detection_score']}/10")
    print(f"  Mitigation Effectiveness: {result['mitigation_score']}/10")

def validate_cwe_id(user_input, cwe_ids):
    if not user_input.isdigit():
        return False, "CWE ID must be numeric"

    if user_input not in cwe_ids:
        return False, "CWE ID not found"

    return True, None

def query_cwe(cwe_ids, cwe_data):
    user_input = input("Enter CWE ID: ").strip()

    valid, error = validate_cwe_id(user_input, cwe_ids)

    if not valid:
        print(f"{error}")
        return

    cwe = next((c for c in cwe_data if c["id"] == user_input), None)
    result = risk_score(cwe)
    display_result(result)

def validate_top_x(value, max_size):
    try:
        x = int(value)
    except ValueError:
        return None, "Must be a number"

    if x <= 0:
        return None, "Must be greater than 0"

    if x > max_size:
        return None, f"Max allowed is {max_size}"

    return x, None

def show_top_cwes(cwe_data):
    results = [risk_score(c) for c in cwe_data]
    results.sort(key=lambda r: r["risk_score"], reverse=True)

    print(f"\n--- Top 25 High-Risk CWEs ---")

    for r in results[:25]:
        print(f"\nID: {r['id']} | {r['name']}")
        print(f"Risk: {r['risk_score']}/10")
        print(f"Likelihood of Exploit: {r['loe_score']} | Consequences: {r['consequence_score']} | "
              f"Detection: {r['detection_score']} | Mitigation: {r['mitigation_score']}")


def main():
    cwe_data = load_cwe_data()
    cwe_ids = {c["id"] for c in cwe_data}

    while True:
        print_menu()
        choice = input("Select option: ").strip()

        if choice == "1":
            query_cwe(cwe_ids, cwe_data)
        elif choice == "2":
            show_top_cwes(cwe_data)
        elif choice == "3":
            print("Exiting...")
            break
        else:
            print("Invalid choice")


if __name__ == "__main__":
    main()
