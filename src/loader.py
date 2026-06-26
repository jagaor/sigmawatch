#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Módulo de carga y validación de reglas Sigma.

Funciones:
    load_rules(rules_dir: str) -> list[dict]
    get_rule_metadata(rule: dict) -> dict
"""

import logging
from pathlib import Path
from typing import List, Dict, Any

import yaml

logger = logging.getLogger(__name__)

# Campos obligatorios en una regla Sigma
REQUIRED_FIELDS = {"title", "detection", "logsource", "level"}


def _validate_rule(rule: dict) -> bool:
    """
    Valida que la regla contenga todos los campos obligatorios.
    Lanza ValueError si falta alguno.
    """
    missing = REQUIRED_FIELDS - set(rule.keys())
    if missing:
        raise ValueError(f"Faltan campos obligatorios: {', '.join(sorted(missing))}")
    return True


def load_rules(rules_dir: str) -> List[Dict[str, Any]]:
    """
    Carga todas las reglas Sigma (ficheros .yml, .yaml) desde un directorio.
    Devuelve una lista de diccionarios con los datos de cada regla,
    incluyendo la clave '_filepath' con la ruta del fichero.
    """
    rules: List[Dict[str, Any]] = []
    path = Path(rules_dir)

    if not path.is_dir():
        raise NotADirectoryError(f"El directorio '{rules_dir}' no existe o no es un directorio")

    # Buscar ficheros .yml y .yaml (orden alfabético para consistencia)
    yaml_files = sorted(path.glob("*.yml")) + sorted(path.glob("*.yaml"))

    if not yaml_files:
        logger.warning("No se encontraron ficheros YAML en %s", rules_dir)
        return rules

    for yaml_file in yaml_files:
        try:
            with open(yaml_file, "r", encoding="utf-8") as f:
                rule = yaml.safe_load(f)

            if not isinstance(rule, dict):
                logger.error("El fichero %s no contiene un diccionario YAML válido", yaml_file)
                continue

            # Validar campos obligatorios
            _validate_rule(rule)

            # Añadir ruta del fichero
            rule["_filepath"] = str(yaml_file)
            rules.append(rule)
            logger.info("Regla cargada: %s (desde %s)", rule.get("title", "sin título"), yaml_file.name)

        except yaml.YAMLError as e:
            logger.error("Error al parsear YAML en %s: %s", yaml_file, e)
        except ValueError as e:
            logger.error("Error de validación en %s: %s", yaml_file, e)
        except Exception as e:
            logger.error("Error inesperado al procesar %s: %s", yaml_file, e)

    return rules


def get_rule_metadata(rule: dict) -> Dict[str, Any]:
    """
    Extrae metadatos relevantes de una regla Sigma para informes.
    """
    return {
        "title": rule.get("title", "Desconocido"),
        "level": rule.get("level", "unknown"),
        "tags": rule.get("tags", []),
        "description": rule.get("description", ""),
        "author": rule.get("author", ""),
    }
