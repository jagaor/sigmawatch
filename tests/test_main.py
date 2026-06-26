#!/usr/bin/env python3
"""Tests para los módulos principales de SigmaWatch."""

import pytest
import yaml
from pathlib import Path

from src import loader, matcher, converter

# --- Fixtures ---

@pytest.fixture
def valid_rule_yaml(tmp_path: Path) -> Path:
    rule = {
        'title': 'Test Rule',
        'status': 'stable',
        'logsource': {'category': 'process_creation', 'product': 'linux'},
        'detection': {'keywords': ['crontab -e'], 'condition': 'keywords'}
    }
    filepath = tmp_path / 'rule.yml'
    with open(filepath, 'w') as f:
        yaml.dump(rule, f)
    return filepath

@pytest.fixture
def missing_detection_rule_yaml(tmp_path: Path) -> Path:
    rule = {
        'title': 'Missing Detection',
        'status': 'stable',
        'logsource': {'category': 'process_creation', 'product': 'linux'}
    }
    filepath = tmp_path / 'rule_missing.yml'
    with open(filepath, 'w') as f:
        yaml.dump(rule, f)
    return filepath

@pytest.fixture
def log_file_with_match(tmp_path: Path) -> Path:
    log_content = "2025-03-20T10:00:00Z user ran crontab -e\n"
    filepath = tmp_path / 'log.txt'
    with open(filepath, 'w') as f:
        f.write(log_content)
    return filepath

@pytest.fixture
def log_file_no_match(tmp_path: Path) -> Path:
    log_content = "2025-03-20T10:00:00Z user ran ls\n"
    filepath = tmp_path / 'log_clean.txt'
    with open(filepath, 'w') as f:
        f.write(log_content)
    return filepath

# --- Tests ---

def test_load_rules_valid(valid_rule_yaml: Path):
    """Test 1: Carga de regla válida mínima."""
    rules = loader.load_rules(str(valid_rule_yaml.parent))
    assert len(rules) == 1
    assert 'title' in rules[0]
    assert rules[0]['title'] == 'Test Rule'

def test_load_rules_missing_field(missing_detection_rule_yaml: Path):
    """Test 2: Regla sin campo 'detection' lanza ValueError."""
    with pytest.raises(ValueError):
        loader.load_rules(str(missing_detection_rule_yaml.parent))

def test_matcher_finds_keyword(valid_rule_yaml: Path, log_file_with_match: Path):
    """Test 3: Matcher encuentra keyword en log."""
    rules = loader.load_rules(str(valid_rule_yaml.parent))
    matches = matcher.scan_log(rules, str(log_file_with_match))
    assert len(matches) == 1
    # Verificar que el match contiene el keyword
    assert 'crontab -e' in matches[0].get('keyword', '')

def test_matcher_no_match(valid_rule_yaml: Path, log_file_no_match: Path):
    """Test 4: Log sin keywords relevantes devuelve lista vacía."""
    rules = loader.load_rules(str(valid_rule_yaml.parent))
    matches = matcher.scan_log(rules, str(log_file_no_match))
    assert len(matches) == 0

def test_converter_splunk_output(tmp_path: Path, valid_rule_yaml: Path):
    """Test 5: Conversión a Splunk genera fichero .spl."""
    rules = loader.load_rules(str(valid_rule_yaml.parent))
    converter.convert_rules(rules, backend='splunk', output_dir=str(tmp_path))
    spl_files = list(tmp_path.glob('*.spl'))
    assert len(spl_files) >= 1
    with open(spl_files[0], 'r') as f:
        content = f.read()
    assert 'index=*' in content

def test_extract_timestamp():
    """Test 6: Extracción de timestamp desde línea de log."""
    line_with_iso = "2025-03-20T10:00:00Z user ran command"
    ts = matcher._extract_timestamp(line_with_iso)
    assert ts == '2025-03-20T10:00:00Z'
    line_no_date = "user ran command"
    ts = matcher._extract_timestamp(line_no_date)
    assert ts is None

def test_slugify():
    """Test 7: Slugify convierte título a lowercase sin espacios."""
    slug = converter._slugify('Título de Prueba')
    assert slug == 'título_de_prueba'
    assert ' ' not in slug
    assert slug.islower()
