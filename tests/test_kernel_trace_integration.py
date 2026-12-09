"""Optional native integration coverage of the packaged verification command."""

import os
import unittest

from faultlens import http_trace_verification


@unittest.skipUnless(os.environ.get('FAULTLENS_KERNEL_INTEGRATION') == '1',
                     'Real eBPF and systemd tests require explicit opt-in on a tracing host.')
class KernelTraceIntegrationTests(http_trace_verification.HTTPTraceVerification):
    pass
