from defusedxml.ElementTree import parse

# Extracts data for each CWE from cwe.xml:
# cwe_id, name, likelihood_of_exploit, common_consequences,
# detection_methods and potential_mitigations
def load_cwe_data():
    tree = parse("cwe.xml")
    root = tree.getroot()

    cwes = []
    namespace = {'cwe': 'http://cwe.mitre.org/cwe-7'}

    for cwe in root.findall(".//cwe:Weakness", namespace):
        cwe_id = cwe.attrib.get("ID")
        name = cwe.attrib.get("Name")
        
        loe = cwe.find("cwe:Likelihood_Of_Exploit", namespace)
        likelihood_of_exploit = loe.text if loe is not None else None

        common_consequences = []
        for consequence in cwe.findall(".//cwe:Consequence", namespace):
            impact = consequence.find("cwe:Impact", namespace)

            common_consequences.append({
                "impact": impact.text if impact is not None else None,
            })
                
        detection_methods = []
        for method in cwe.findall(".//cwe:Detection_Method", namespace):
            effectiveness = method.find("cwe:Effectiveness", namespace)

            detection_methods.append({
                "effectiveness": effectiveness.text if effectiveness is not None else None
            })

        potential_mitigations = []
        for mitigation in cwe.findall(".//cwe:Mitigation", namespace):
            effectiveness = mitigation.find("cwe:Effectiveness", namespace)

            potential_mitigations.append({
                "effectiveness": effectiveness.text if effectiveness is not None else None,
            })

        cwes.append({
            "id": cwe_id,
            "name": name,
            "likelihood_of_exploit": likelihood_of_exploit,
            "common_consequences": common_consequences,
            "detection_methods": detection_methods,
            "potential_mitigations": potential_mitigations
        })

    return cwes