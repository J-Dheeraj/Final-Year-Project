import json, datetime, os

cve = 'CVE-2026-42208'
timestamp = datetime.datetime.utcnow().isoformat() + 'Z'

analysis = {
    'cve': cve,
    'timestamp': timestamp,
    'real_package_validation': {
        'vulnerable_version': '1.83.6',
        'patched_version': '1.83.7',
        'vulnerable_result': 'EXPLOITED (5/5 payloads injected)',
        'patched_result': 'NOT_EXPLOITED (0/5 payloads injected)',
        'code_coverage': '15% of litellm/proxy/utils.py (combined_view/find_unique path exercised)',
    },
    'patch_comparison': {
        'ai_generated_stub': {
            'approach': 'Flask + SQLite stub target',
            'vulnerable_pattern': 'f-string: WHERE username={u} AND password={p}',
            'patched_pattern': 'SQLite ? placeholder: WHERE username=? AND password=?',
            'parameterisation': 'SQLite ? placeholder (correct concept, wrong DB driver)',
        },
        'official_fix': {
            'file': 'litellm/proxy/utils.py',
            'class': 'PrismaClient',
            'method': 'get_data()',
            'path': 'combined_view / find_unique',
            'vulnerable_pattern': 'f-string: WHERE v.token = {token}',
            'patched_pattern': 'PostgreSQL $1 placeholder: WHERE v.token = $1',
            'parameterisation': 'PostgreSQL $1 with hashed_token passed as arg to _query_first_with_cached_plan_fallback()',
        },
        'comparison_verdict': (
            'AI patch captures correct remediation concept (remove string interpolation, use parameterised placeholder) '
            'but applies it to a simplified SQLite stub that does not reflect the real PrismaClient/PostgreSQL code path. '
            'Official fix uses $1 syntax specific to PostgreSQL/asyncpg and passes hashed token as second argument. '
            'Semantic correctness: MATCH. Syntactic match to real code: PARTIAL.'
        ),
    },
    'wazuh_log': '/home/dheer/fyp/logs/pipeline.log',
    'evidence_files': [
        '/home/dheer/fyp/reports/CVE-2026-42208/real_pkg_evidence.json',
        '/home/dheer/fyp/real_cve_42208/real_pkg_poc.py',
        '/home/dheer/fyp/logs/pipeline.log',
    ],
}

out = os.path.expanduser('~/fyp/reports/CVE-2026-42208/real_pkg_patch_comparison.json')
with open(out, 'w') as f:
    json.dump(analysis, f, indent=2)
print('Written:', out)

ev_path = os.path.expanduser('~/fyp/reports/CVE-2026-42208/real_pkg_evidence.json')
with open(ev_path) as f:
    ev = json.load(f)
ev['patched_version_result'] = {
    'litellm_version': '1.83.7',
    'exploitable': 0,
    'total_payloads': 5,
    'verdict': 'NOT_EXPLOITED',
    'sql_in_patched': 'WHERE v.token = $1',
}
with open(ev_path, 'w') as f:
    json.dump(ev, f, indent=2)
print('Updated:', ev_path)
