from nvd import extract_affected_products


def test_extract_affected_products_from_cpe_criteria():
    record = {
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {"criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"},
                            {"criteria": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*"},
                        ],
                        "children": [],
                    }
                ]
            }
        ]
    }
    assert extract_affected_products(record) == ["apache log4j", "apache tomcat"]
