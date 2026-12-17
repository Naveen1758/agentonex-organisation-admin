from agentonex_platform_api.server_insights import classify, health_score, parse_size


def test_score_names_the_weak_point():
    result = health_score(10, 93, 20, [{"name": "Redis", "up": True}])
    assert result["summary"].startswith("Memory is the weak point")
    assert result["status"] == "WARNING" and result["score"] == 68


def test_a_stopped_service_is_critical():
    result = health_score(5, 30, 20, [{"name": "Redis", "up": False}])
    assert result["status"] == "CRITICAL" and "Redis" in result["summary"]
    assert health_score(5, 30, 20, [])["score"] == 100


def test_processes_are_grouped_by_application():
    assert classify(r"D:\x\Agento\apps\backend\.venv\python.exe -m uvicorn agentonex_platform_api.main:app", "") == "Platform API"
    assert classify("python -m uvicorn app.main:app", r"D:\x\Agento\apps\backend") == "Studio API & workers (Layers 3-4)"
    assert classify("notepad.exe", r"C:\Users") is None
    assert parse_size("223.3MiB") == int(223.3 * 1024**2)
