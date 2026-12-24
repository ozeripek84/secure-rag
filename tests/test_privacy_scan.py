from privacy_scan import find_secrets


def test_real_looking_data_is_found_and_the_invented_people_are_not():
    assert find_secrets("write to someone@" + "gmail.com", []) == ["e-mail"]
    assert find_secrets("call +90 " + "532 111 2233", []) == ["phone"]
    assert find_secrets("key sk-" + "a" * 20, []) == ["api key"]
    assert find_secrets("see /Users/" + "someone/x", []) == ["home folder"]
    assert find_secrets("mara.linde@brindlemoor.example, +44 1632 960114", []) == []
    assert find_secrets("A Secret Name", ["secret name"]) == ["forbidden word: secret name"]
