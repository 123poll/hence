#!/usr/bin/env python3
"""兼容入口：∴¹/∴² 时代的 h1.py，转发到 ∴⁴ h4.py。"""
import sys,os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from h4 import main
main()
