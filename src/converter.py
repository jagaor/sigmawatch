#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Módulo de conversión de reglas Sigma a queries de SIEM.
Autor: Javier Garrido Ortiz
"""

import json
import re
from pathlib import Path


def _slugify(text: str) -> str:
    """Convierte un texto a slug (minúsculas, guiones)."""
    text = text.lower()
    text = re.sub(r'[^a-z0-9]+', '-', text)
    text = text.strip('-')
    return text


def _build_spl_query(rule: dict) -> str:
    """Construye una query SPL a partir de una regla."""
    title = rule.get('title', 'Sin título')
    keywords = rule.get('detection', {}).get('keywords', [])
    if not keywords:
        return f'| {title} (sin keywords)'
    keyword_conditions = ' OR '.join(keywords)
    return f'index=* ({keyword_conditions})'


def _build_es_query(rule: dict) -> dict:
    """Construye una query Elasticsearch DSL a partir de una regla."""
    keywords = rule.get('detection', {}).get('keywords', [])
    should_clauses = []
    for kw in keywords:
        should_clauses.append({"match_phrase": {"message": kw}})
    return {"query": {"bool": {"should": should_clauses}}}


def convert_rules(rules: list[dict]