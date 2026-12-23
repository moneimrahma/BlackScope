"""For tests of single detectors: what they say, before the scan decides what it asks."""

import unittest
from unittest import mock

from blackscope import weakness_scan


def setUpModule():
    unittest.enterModuleContext(mock.patch.object(weakness_scan, "ONE_PLACE", False))
