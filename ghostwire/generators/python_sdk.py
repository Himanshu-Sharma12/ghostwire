"""Python SDK generator module for GhostWire.
Synthesizes a production-ready, typed Python client library using httpx.
"""

from pathlib import Path
from typing import Dict, List, Optional, Set
from ..core.models import AuthInfo, EndpointModel
from .naming import path_segments, python_doc_text, python_identifier

# Environment variables the generated client reads credentials from
AUTH_ENV_VARS = {
    "bearer": "API_TOKEN",
    "basic": "API_BASIC_AUTH",
    "custom": "API_AUTHORIZATION",
    "api_key": "API_KEY",
    "cookie": "API_SESSION",
}


def is_graphql_body(ep: EndpointModel) -> bool:
    return bool(ep.graphql_operation and ep.request_body and isinstance(ep.request_body.example_payload, dict))


def python_f_string_text(text: str) -> str:
    """Escapes static text for embedding in a generated double-quoted f-string."""
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("{", "{{").replace("}", "}}")


class PythonSdkGenerator:
    def __init__(self, client_class_name: str = "ApiClient", embed_secrets: bool = False):
        """
        embed_secrets writes the captured credential into the generated code as a default value.
        It is off by default so generated SDKs can be shared without leaking a live session.
        """
        self.client_class_name = client_class_name
        self.embed_secrets = embed_secrets

    def _auth_lines(self, auth: Optional[AuthInfo]) -> List[str]:
        """Returns the constructor lines that read the credential and set the auth header."""
        if not auth or auth.auth_type not in AUTH_ENV_VARS:
            return []
        env_var = AUTH_ENV_VARS[auth.auth_type]
        fallback = repr(auth.token_value) if (self.embed_secrets and auth.token_value) else "None"
        lines = [f'        auth_token = auth_token or os.environ.get("{env_var}") or {fallback}']

        if auth.auth_type == "bearer":
            lines += ['        if auth_token:', '            self.headers["Authorization"] = f"Bearer {auth_token}"']
        elif auth.auth_type == "basic":
            lines += ['        if auth_token:', '            self.headers["Authorization"] = f"Basic {auth_token}"']
        elif auth.auth_type == "custom":
            lines += ['        if auth_token:', '            self.headers["Authorization"] = auth_token']
        elif auth.auth_type == "api_key":
            lines += ['        if auth_token:', f'            self.headers[{auth.header_name or "x-api-key"!r}] = auth_token']
        elif auth.auth_type == "cookie":
            cookie_name = auth.cookie_name or "session"
            lines += ['        if auth_token:', f'            self.headers["Cookie"] = {cookie_name + "="!r} + auth_token']
        return lines

    def _class_lines(self, class_name: str, is_async: bool, endpoints: List[EndpointModel],
                     auth: Optional[AuthInfo], base_url: str) -> List[str]:
        client_cls = "httpx.AsyncClient" if is_async else "httpx.Client"
        lines = [
            f'class {class_name}:',
            f'    def __init__(self, base_url: str = {base_url!r},',
            '                 auth_token: Optional[str] = None,',
            '                 timeout: float = 30.0):',
            '        self.base_url = base_url.rstrip("/")',
            '        self.headers: Dict[str, str] = {',
            '            "User-Agent": "GhostWire-Client/1.0",',
            '            "Accept": "application/json",',
            '        }',
        ]
        lines.extend(self._auth_lines(auth))
        lines.extend([
            f'        self.client = {client_cls}(base_url=self.base_url, headers=self.headers, timeout=timeout)',
            '',
        ])

        if is_async:
            lines.extend([
                '    async def aclose(self):',
                '        await self.client.aclose()',
                '',
                '    async def __aenter__(self):',
                '        return self',
                '',
                '    async def __aexit__(self, exc_type, exc_val, exc_tb):',
                '        await self.aclose()',
                '',
                '    async def _request(self, method: str, path: str, params: Optional[Dict[str, Any]] = None,',
                '                       json: Any = None, data: Any = None, files: Any = None,',
                '                       content: Optional[str] = None, headers: Optional[Dict[str, str]] = None) -> Any:',
                '        response = await self.client.request(method=method, url=path, params=params, json=json, data=data,',
                '                                             files=files, content=content, headers=headers)',
                '        response.raise_for_status()',
                '        if response.status_code == 204 or not response.content:',
                '            return {"status_code": response.status_code, "success": True}',
                '        try:',
                '            return response.json()',
                '        except ValueError:',
                '            return {"raw_text": response.text, "status_code": response.status_code}',
                '',
            ])
        else:
            lines.extend([
                '    def close(self):',
                '        self.client.close()',
                '',
                '    def __enter__(self):',
                '        return self',
                '',
                '    def __exit__(self, exc_type, exc_val, exc_tb):',
                '        self.close()',
                '',
                '    def _request(self, method: str, path: str, params: Optional[Dict[str, Any]] = None,',
                '                 json: Any = None, data: Any = None, files: Any = None,',
                '                 content: Optional[str] = None, headers: Optional[Dict[str, str]] = None) -> Any:',
                '        response = self.client.request(method=method, url=path, params=params, json=json, data=data,',
                '                                       files=files, content=content, headers=headers)',
                '        response.raise_for_status()',
                '        if response.status_code == 204 or not response.content:',
                '            return {"status_code": response.status_code, "success": True}',
                '        try:',
                '            return response.json()',
                '        except ValueError:',
                '            return {"raw_text": response.text, "status_code": response.status_code}',
                '',
            ])

        if any(ep.graphql_batch for ep in endpoints):
            lines.extend([
                '    @staticmethod',
                '    def _batch_result(result: Any) -> Any:',
                '        """Unwraps the single operation\'s result from a batched GraphQL response."""',
                '        item = result[0] if isinstance(result, list) and result else result',
                '        if isinstance(item, dict) and "index" in item and "result" in item:',
                '            return item["result"]',
                '        return item',
                '',
            ])

        method_names: Set[str] = set()
        for ep in endpoints:
            lines.extend(self._method_lines(ep, method_names, base_url, is_async=is_async))

        return lines

    def generate_code(self, endpoints: List[EndpointModel], auth: Optional[AuthInfo] = None) -> str:
        """Generates the complete Python SDK source code as a string, providing both ApiClient and AsyncApiClient."""
        base_url = endpoints[0].base_url if endpoints else "https://api.example.com"
        env_var = AUTH_ENV_VARS.get(auth.auth_type) if auth else None
        async_class_name = f"Async{self.client_class_name}"

        lines = [
            '"""',
            'Auto-generated Python SDK generated by GhostWire.',
            'Typed sync and async clients with automated auth and one method per discovered endpoint.',
        ]
        if env_var:
            lines.append(f'Credentials are read from the `auth_token` argument or the {env_var} environment variable.')
        lines.extend([
            '"""',
            '',
            'import os',
            'from typing import Any, Dict, List, Optional, Union',
            'from urllib.parse import quote',
            '',
            'import httpx',
            '',
            f'__all__ = ["{self.client_class_name}", "{async_class_name}"]',
            '',
            '',
        ])

        # Generate synchronous client
        lines.extend(self._class_lines(self.client_class_name, False, endpoints, auth, base_url))
        lines.extend(['', ''])
        # Generate asynchronous client
        lines.extend(self._class_lines(async_class_name, True, endpoints, auth, base_url))

        return "\n".join(lines)

    def _method_lines(self, ep: EndpointModel, method_names: Set[str], default_base_url: str,
                      is_async: bool = False) -> List[str]:
        op_name = python_identifier(ep.operation_id, method_names)
        path_params = [p for p in ep.parameters if p.location == "path"]
        query_params = [p for p in ep.parameters if p.location == "query"]
        graphql = is_graphql_body(ep)

        arg_names: Set[str] = set()
        py_names: Dict[str, str] = {}
        args = ["self"]
        for p in path_params:
            py_names[p.name] = python_identifier(p.name, arg_names)
            args.append(f"{py_names[p.name]}: Union[str, int]")
        if graphql:
            args.append("variables: Optional[Dict[str, Any]] = None")
        elif ep.request_body:
            payload_type = "str" if ep.request_body.encoding == "text" else "Dict[str, Any]"
            args.append(f"payload: Optional[{payload_type}] = None")
        query_names: Dict[str, str] = {}
        for q in query_params:
            query_names[q.name] = python_identifier(q.name, arg_names)
            args.append(f"{query_names[q.name]}: Optional[Any] = None")

        def_prefix = "    async def" if is_async else "    def"
        lines = [f"{def_prefix} {op_name}({', '.join(args)}) -> Any:"]

        # Docstring (captured names are escaped so they cannot terminate it or form bad escapes)
        doc_path = f"{ep.path} ({ep.graphql_operation})" if ep.graphql_operation else ep.path
        doc = [ep.summary, f"Endpoint: {ep.method} {doc_path}"]
        if ep.base_url != default_base_url:
            doc.append(f"Host: {ep.base_url}")
        if path_params:
            doc.append("Path Parameters:")
            doc.extend(f"    {py_names[p.name]}: {p.description or 'Identifier'}" for p in path_params)
        if query_params:
            doc.append("Query Parameters:")
            doc.extend(f"    {query_names[q.name]}: {q.description or 'Filter option'}" for q in query_params)
        lines.append(f'        """{python_doc_text(doc[0])}')
        lines.extend(f"        {python_doc_text(line)}" for line in doc[1:])
        lines.append('        """')

        # Path formatting: escape static text for the f-string, URL-encode parameters
        parts = []
        for segment in path_segments(ep.path):
            if segment.startswith("{") and segment[1:-1] in py_names:
                parts.append(f"{{quote(str({py_names[segment[1:-1]]}), safe='')}}")
            else:
                parts.append(python_f_string_text(segment))
        # Endpoints on another host than the client's base URL are called with an absolute URL
        host_prefix = "" if ep.base_url == default_base_url else python_f_string_text(ep.base_url)
        lines.append(f'        endpoint_path = f"{host_prefix}{"".join(parts)}"')

        # Query dict
        if query_params:
            lines.append("        params: Dict[str, Any] = {}")
            for q in query_params:
                lines.append(f'        if {query_names[q.name]} is not None:')
                lines.append(f'            params[{q.name!r}] = {query_names[q.name]}')
        else:
            lines.append("        params = None")

        body_kwargs = ""
        if graphql:
            document = {k: v for k, v in ep.request_body.example_payload.items() if k != "variables"}
            lines.append(f"        body = {{**{document!r}, \"variables\": variables or {{}}}}")
            # Batched transports expect a list of operations, even for a single one
            body_kwargs = ", json=[body]" if ep.graphql_batch else ", json=body"
        elif ep.request_body:
            encoding = ep.request_body.encoding
            if encoding == "form":
                body_kwargs = ", data=payload"
            elif encoding == "multipart":
                body_kwargs = ", files={k: (None, str(v)) for k, v in (payload or {}).items()}"
            elif encoding == "text":
                body_kwargs = f", content=payload, headers={{'Content-Type': {ep.request_body.content_type!r}}}"
            else:
                body_kwargs = ", json=payload"

        req_call = f"await self._request({ep.method.upper()!r}, endpoint_path, params=params{body_kwargs})" if is_async else f"self._request({ep.method.upper()!r}, endpoint_path, params=params{body_kwargs})"
        if graphql and ep.graphql_batch:
            call = f"self._batch_result({req_call})"
        else:
            call = req_call
        lines.append(f"        return {call}")
        lines.append('')
        return lines

    def export_file(self, endpoints: List[EndpointModel], auth: Optional[AuthInfo],
                    output_dir: Path) -> Path:
        """Exports the generated Python SDK client.py."""
        output_dir.mkdir(parents=True, exist_ok=True)
        code = self.generate_code(endpoints, auth)
        file_path = output_dir / "client.py"
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(code)
        return file_path
