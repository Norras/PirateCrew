from offense.catalog_author import author_technique, build_author_prompt


def test_prompt_lists_path_and_param_in_vector_mode():
    p = build_author_prompt("http", "ctx", vector_mode=True)
    assert "{path}" in p and "{param}" in p


def test_prompt_default_mode_has_no_path_param():
    p = build_author_prompt("http", "ctx")
    assert "{path}" not in p and "{param}" not in p


def test_author_forces_requires_vector():
    raw = ('{"id":"web.x","command_template":"sqlmap -u http://{target}:{port}/{path} '
           '-p {param} --batch","requires":[],"tool":"sqlmap"}')
    tech = author_technique("http", "ctx", lambda _p: raw, vector_mode=True)
    assert tech is not None and tech.requires == {"vector"}


def test_vector_mode_rejects_template_without_placeholders():
    raw = ('{"id":"web.y","command_template":"sqlmap -u http://{target}:{port}/ --batch",'
           '"requires":[],"tool":"sqlmap"}')
    assert author_technique("http", "ctx", lambda _p: raw, vector_mode=True) is None


def test_vector_mode_rejects_template_with_only_path():
    raw = ('{"id":"web.z","command_template":"sqlmap -u http://{target}:{port}/{path} --batch",'
           '"requires":[],"tool":"sqlmap"}')
    assert author_technique("http", "ctx", lambda _p: raw, vector_mode=True) is None
