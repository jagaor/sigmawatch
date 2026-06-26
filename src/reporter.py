#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Autor: Javier Garrido Ortiz
# Módulo de presentación de resultados para SigmaWatch

import json
from datetime import datetime
from typing import List, Dict

from rich.console import Console
from rich.table import Table

console = Console()


def print_report(matches: List[Dict], fmt: str = 'table') -> None:
    """
    Imprime los resultados de detección en formato tabla o JSON.
    Args:
        matches: Lista de diccionarios con campos 'rule', 'severity', 'timestamp', 'line_number', 'keyword'
        fmt: 'table' para Rich table, 'json' para JSON estructurado
    """
    if not matches:
        console.print("[green]No se han detectado coincidencias[/green]")
        return

    if fmt == 'table':
        table = Table(title="Resultados de SigmaWatch")
        table.add_column("Regla", style="bold green")
        table.add_column("Severidad", no_wrap=True)
        table.add_column("Timestamp")
        table.add_column("Línea#", justify="right")
        table.add_column("Keyword")

        for match in matches:
            severity = match.get('severity', 'LOW')
            if severity == 'HIGH':
                sev_style = "red"
            elif severity == 'MEDIUM':
                sev_style = "yellow"
            else:
                sev_style = "blue"
            table.add_row(
                match.get('rule', ''),
                f"[{sev_style}]{severity}[/{sev_style}]",
                match.get('timestamp', ''),
                str(match.get('line_number', '')),
                match.get('keyword', '')
            )
        console.print(table)
    elif fmt == 'json':
        console.print(json.dumps(matches, indent=2, ensure_ascii=False))
    else:
        raise ValueError(f"Formato no soportado: {fmt}")


def save_json(matches: List[Dict], output_path: str) -> None:
    """
    Guarda los matches como JSON en un fichero, incluyendo metadatos.
    Args:
        matches: Lista de diccionarios con resultados
        output_path: Ruta del fichero de salida
    """
    output = {
        "scan_date": datetime.now().isoformat(),
        "total_matches": len(matches),
        "matches": matches
    }
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(output, f, indent=2, ensure_ascii=False)
    console.print(f"[green]Resultados guardados en {output_path}[/green]")


def print_summary(n_rules: int, n_matches: int, elapsed: float) -> None:
    """
    Imprime un resumen de la ejecución.
    Args:
        n_rules: Número de reglas cargadas
        n_matches: Número de coincidencias encontradas
        elapsed: Tiempo transcurrido en segundos
    """
    console.print(f"[bold]Reglas procesadas:[/bold] {n_rules}  "
                  f"[bold]Coincidencias:[/bold] {n_matches}  "
                  f"[bold]Tiempo:[/bold] {elapsed:.2f}s")
