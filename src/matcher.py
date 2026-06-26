#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# SigmaWatch - matcher.py
# Copyright (C) 2025 Javier Garrido Ortiz
# Licencia: GNU General Public License v3.0 - ver LICENSE

"""
Módulo de detección de SigmaWatch.

Recibe una lista de reglas Sigma (diccionarios) y un iterador de líneas de log.
Aplica la lógica de detección de cada regla sobre cada línea mediante
coincidencia de palabras clave (keywords) o condiciones personalizadas.
Acumula los matches encontrados con timestamp y número de línea.
"""

import re
from typing import Dict, Iterator, List, Optional, Tuple

# Estructura interna para un match
default_match = {
    'title': ''