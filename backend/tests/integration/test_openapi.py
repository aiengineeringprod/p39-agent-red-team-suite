async def test_openapi_document_has_summaries_tags_and_request_examples(memory_client):
    client, _ = memory_client
    schema = (await client.get("/openapi.json")).json()
    assert schema["info"]["title"] == "P39 | Agent Red-Team Suite"
    for path, methods in schema["paths"].items():
        for method, operation in methods.items():
            assert operation.get("summary"), (method, path)
            assert operation.get("tags"), (method, path)
    run_request = schema["components"]["schemas"]["RunRequest"]
    assert run_request.get("examples")
    assert "/api/v1/runs" in schema["paths"] and "post" in schema["paths"]["/api/v1/runs"]


async def test_swagger_ui_is_served(memory_client):
    client, _ = memory_client
    page = await client.get("/docs")
    assert page.status_code == 200 and "swagger" in page.text.lower()


async def test_authenticated_routes_are_documented_with_the_error_envelope(memory_client):
    client, _ = memory_client
    schema = (await client.get("/openapi.json")).json()
    assert "ErrorResponse" in schema["components"]["schemas"]
    assert "401" in schema["paths"]["/api/v1/runs"]["post"]["responses"]
