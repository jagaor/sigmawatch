#!/usr/bin/env python3
"""
SigmaWatch - Punto de entrada CLI.
Autor: Javier Garrido Ortiz
"""

import sys
import click
from pathlib import Path
from rich.console import Console
from rich.table import Table

from src.loader import load_rules
from src.matcher import scan_log
from src.converter import convert_rules
from src.reporter import print_report, save_json

console = Console()
VERSION = "1.0.0"

@click.group()
def cli():
    """SigmaWatch: Detecta persistencia en Linux mediante reglas Sigma."""
    pass

@cli.command()
@click.option('--rules', default='rules/', help='Directorio con reglas Sigma YAML.')
@click.option('--log', required=True, help='Ruta al fichero de log o "-" para stdin.')
@click.option('--format', type=click.Choice(['table', 'json']), default='table', help='Formato de salida.')
@click.option('--output', help='Ruta opcional para guardar reporte JSON.')
def scan(rules, log, format, output):
    """Escanea logs en busca de persistencia."""
    # Cargar reglas Sigma desde el directorio especificado
    try:
        sigma_rules = load_rules(rules)
    except Exception as e:
        console.print(f"[red]Error al cargar reglas: {e}[/red]")
        sys.exit(1)

    # Mostrar encabezado con versión, reglas cargadas y fichero analizado
    console.print(f"[bold cyan]SigmaWatch v{VERSION}[/bold cyan]")
    console.print(f"Reglas cargadas: {len(sigma_rules)}")
    console.print(f"Analizando: {log if log != '-' else 'stdin'}")

    # Ejecutar escaneo sobre el log
    try:
        if log == '-':
            log_lines = sys.stdin
        else:
            log_lines = open(log, 'r', encoding='utf-8')
        matches = scan_log(sigma_rules, log_lines)
    except Exception as e:
        console.print(f"[red]Error durante el escaneo: {e}[/red]")
        sys.exit(1)
    finally:
        if log != '-' and 'log_lines' in locals():
            log_lines.close()

    # Mostrar reporte en formato tabla o JSON
    print_report(matches, format=format)

    # Resumen con número de coincidencias
    console.print(f"\n[bold]Resumen: {len(matches)} coincidencias encontradas.[/bold]")

    # Guardar reporte JSON si se especificó --output
    if output:
        try:
            save_json(matches, output)
            console.print(f"Reporte guardado en: {output}")
        except Exception as e:
            console.print(f"[red]Error al guardar reporte: {e}[/red]")
            sys.exit(1)

@cli.command()
@click.option('--rules', default='rules/', help='Directorio con reglas Sigma YAML.')
@click.option('--backend', type=click.Choice(['splunk', 'elasticsearch', 'all']), default='all', help='Backend de destino.')
@click.option('--output-dir', default='output/', help='Directorio donde guardar las queries.')
def convert(rules, backend, output_dir):
    """Convierte reglas Sigma a queries de SIEM."""
    # Cargar reglas Sigma
    try:
        sigma_rules = load_rules(rules)
    except Exception as e:
        console.print(f"[red]Error al cargar reglas: {e}[/red]")
        sys.exit(1)

    # Convertir reglas a los formatos solicitados
    try:
        generated_files = convert_rules(sigma_rules, backend, output_dir)
    except Exception as e:
        console.print(f"[red]Error durante la conversión: {e}[/red]")
        sys.exit(1)

    # Mostrar ficheros generados
    console.print("[bold green]Conversión completada. Ficheros generados:[/bold green]")
    for f in generated_files:
        console.print(f"  - {f}")

if __name__ == '__main__':
    cli()
