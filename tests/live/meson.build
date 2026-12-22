# License: 5G-MAG Public License (v1.0)
# Copyright: (C) 2026 5G-MAG
#
# For full license terms please see the LICENSE file distributed with this
# program. If this file is missing then the license can be retrieved from
# https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
#

python_for_http_tests = find_program('python3')

# HTTP level tests: each one starts the daemon and sends requests to M1 (see m1_http_test.py)
test('test-msaf-m1-http',
    python_for_http_tests,
    args : files('m1_http_test.py'),
    env : {
        'MSAFD' : msafd_exe.full_path(),
        'MSAF_CONFIG' : msaf_generated_config.full_path(),
        'MSAF_CERTMGR' : meson.project_source_root() / 'tools' / 'bash' / 'certmgr',
    },
    depends : msafd_exe,
    is_parallel : false,
    suite : 'live')
