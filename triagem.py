#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Triagem (protótipo) · Aratiri · SancaThon 2026

Diagnóstico de hardware descartado e "passaporte da máquina".

Dois comandos:

  scan    roda na máquina descartada: lê o inventário, testa a saúde de cada
          componente, decide o destino (reusar, revender ou reciclar) e grava
          o passaporte em JSON. Pode enviar cada etapa ao painel ao vivo.

  sanitizar  APAGA dados dos discos do passaporte (NIST SP 800-88: Clear/Purge),
          verifica por amostragem e emite um registro. Por padrão só simula.

  painel  roda no notebook da demonstração: serve o painel web (painel.html)
          e recebe os passaportes enviados pelo scan.

Só o comando "sanitizar" apaga dados (e só com --executar e confirmação
digitada). Scan e painel apenas leem. Os métodos de Purge (hdparm, nvme-cli)
ainda NÃO foram testados em hardware real: teste em disco descartável.

Dependências: Python 3.8+ (biblioteca padrão). Ferramentas opcionais, usadas
quando existirem: dmidecode, smartctl (smartmontools), lspci (pciutils),
nvidia-smi, ipmitool, memtester, lsblk. Para leitura completa, rode como root.

No Windows (sem pendrive), o scan lê o inventário e a saúde dos discos pelo
próprio Windows (CIM/WMI via PowerShell, somente leitura). Para horas de uso,
desgaste e capacidade da bateria, rode o PowerShell como administrador.
  python triagem.py scan --painel   faz o scan e abre o painel no navegador
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import random
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib import request as urlrequest

AQUI = Path(__file__).resolve().parent
VERSAO = "0.1-prototipo"
WINDOWS = platform.system() == "Windows"

# --------------------------------------------------------------------------
# Premissas de preço e limites. VALORES DE EXEMPLO: calibre em precos.json
# com preços reais de mercado antes de apresentar como estimativa.
# --------------------------------------------------------------------------
PRECOS_PADRAO = {
    "_aviso": "Veja _origem e _referencias em precos.json: itens 'exemplo' não têm fonte; itens 'referencia' são preços de varejo (teto de revenda).",
    "fator_repasse": 1.0,
    "ram_brl_por_gb": {"DDR3": 5.0, "DDR4": 12.0, "DDR5": 25.0, "outro": 3.0},
    "ssd_brl_por_gb": 0.15,
    "hdd_brl_por_gb": 0.05,
    "cpu_brl": 80.0,
    "gpu_dedicada_brl": 300.0,
    "bateria_brl": 50.0,
    "reciclagem_placa_mae_brl": 25.0,
    "reciclagem_outros_brl": 5.0,
    "fator_valor_atencao": 0.5,
    "limites": {
        "disco_horas_max": 40000,
        "hdd_horas_max": 30000,
        "ssd_desgaste_max_pct": 80,
        "bateria_saude_min_pct": 60,
        "ram_min_gb_reuso": 4,
        "gpu_temp_max_c": 90,
    },
    # Carbono incorporado (fabricação) por GB, em gCO2e, como faixa {min, max} com fonte. Vazio = não calcula.
    "co2_g_por_gb": {},
    "_origem": {},
    "_referencias": [],
}


def agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sh(cmd, timeout=60):
    """Executa um comando e devolve (codigo, stdout, stderr); (None, '', '') se não existir."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired):
        return None, "", ""


def tem(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def eh_root() -> bool:
    if WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def ler(caminho, padrao=""):
    try:
        return Path(caminho).read_text(errors="ignore").strip()
    except OSError:
        return padrao


def num(txt, padrao=None):
    m = re.search(r"-?\d+(?:[.,]\d+)?", str(txt if txt is not None else ""))
    return float(m.group(0).replace(",", ".")) if m else padrao


def carregar_precos(caminho):
    cfg = json.loads(json.dumps(PRECOS_PADRAO))
    p = Path(caminho) if caminho else AQUI / "precos.json"
    if p.exists():
        try:
            extra = json.loads(p.read_text(encoding="utf-8"))
            for k, v in extra.items():
                if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                    cfg[k].update(v)
                else:
                    cfg[k] = v
        except (OSError, ValueError) as e:
            print(f"[aviso] não consegui ler {p}: {e}. Usando premissas padrão.", file=sys.stderr)
    return cfg


# --------------------------------------------------------------------------
# Windows: inventário por CIM/WMI (somente leitura), uma chamada ao PowerShell
# --------------------------------------------------------------------------
PS_INVENTARIO = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$r = [ordered]@{}
$r.cs = Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, TotalPhysicalMemory
$r.bios = Get-CimInstance Win32_BIOS | Select-Object SerialNumber, SMBIOSBIOSVersion
$r.cpu = @(Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors)
$r.ram = @(Get-CimInstance Win32_PhysicalMemory | Select-Object Capacity, SMBIOSMemoryType, Manufacturer, Speed, DeviceLocator)
$r.board = Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer, Product
$r.gpu = @(Get-CimInstance Win32_VideoController | Select-Object Name, AdapterCompatibility)
$r.disks = @(Get-PhysicalDisk | ForEach-Object {
    $rc = $null
    try { $rc = $_ | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
    [ordered]@{
        DeviceId = $_.DeviceId; FriendlyName = $_.FriendlyName; SerialNumber = $_.SerialNumber
        Size = $_.Size; MediaType = [string]$_.MediaType; BusType = [string]$_.BusType
        HealthStatus = [string]$_.HealthStatus; Counters = ($null -ne $rc)
        Wear = $rc.Wear; PowerOnHours = $rc.PowerOnHours; Temperature = $rc.Temperature
        ReadErrorsUncorrected = $rc.ReadErrorsUncorrected; WriteErrorsUncorrected = $rc.WriteErrorsUncorrected
    }
})
$r.bat_present = @(Get-CimInstance Win32_Battery).Count
$r.bat_full = @(Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity | Select-Object FullChargedCapacity)
$r.bat_design = @(Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData | Select-Object DesignedCapacity)
$r.bat_cycles = @(Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount | Select-Object CycleCount)
$r | ConvertTo-Json -Depth 4 -Compress
"""

# SMBIOS "Memory Device Type" (Win32_PhysicalMemory.SMBIOSMemoryType)
TIPOS_SMBIOS = {24: "DDR3", 26: "DDR4", 34: "DDR5", 29: "LPDDR3", 30: "LPDDR4", 35: "LPDDR5"}
MARCAS_VIRTUAIS = (("vmware", "vmware"), ("virtualbox", "oracle"), ("virtual machine", "microsoft"),
                   ("qemu", "qemu"), ("kvm", "kvm"), ("xen", "xen"))
_win_cache = {}


def win_inventario() -> dict:
    """Roda o PS_INVENTARIO uma vez e devolve o JSON (vazio se o PowerShell falhar)."""
    if "r" not in _win_cache:
        cod = base64.b64encode(PS_INVENTARIO.encode("utf-16-le")).decode()
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", cod],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
            _win_cache["r"] = json.loads(r.stdout or "{}")
        except (OSError, subprocess.TimeoutExpired, ValueError) as e:
            print(f"[aviso] não consegui ler o inventário pelo PowerShell: {e}", file=sys.stderr)
            _win_cache["r"] = {}
    return _win_cache["r"]


def lista(x):
    return [] if x is None else (x if isinstance(x, list) else [x])


def limpo(txt):
    txt = str(txt or "").strip()
    return None if txt.lower() in ("", "default string", "to be filled by o.e.m.", "not specified") else txt


def win_sistema():
    w = win_inventario()
    cs, bios = w.get("cs") or {}, w.get("bios") or {}
    fab, modelo = limpo(cs.get("Manufacturer")), limpo(cs.get("Model"))
    texto = f"{fab or ''} {modelo or ''}".lower()
    virt = next((v for marca, v in MARCAS_VIRTUAIS if marca in texto), None)
    return {
        "fabricante": fab, "modelo": modelo, "serial": limpo(bios.get("SerialNumber")),
        "bios": limpo(bios.get("SMBIOSBIOSVersion")), "arquitetura": platform.machine(),
        "sistema_operacional_de_diagnostico": f"Windows {platform.release()} (sem pendrive)",
        "virtual": bool(virt), "tipo_virtualizacao": virt,
    }


def win_cpu():
    cpus = lista(win_inventario().get("cpu"))
    modelo = limpo(cpus[0].get("Name")) if cpus else None
    modelo = modelo or platform.processor() or "Processador não identificado"
    nucleos = sum(int(c.get("NumberOfCores") or 0) for c in cpus) or None
    threads = sum(int(c.get("NumberOfLogicalProcessors") or 0) for c in cpus) or os.cpu_count()
    desc = modelo + (f" · {nucleos} núcleos" if nucleos else "")
    return [("CPU", desc, {"modelo": modelo, "soquetes": len(cpus) or 1, "nucleos": nucleos, "threads": threads})]


def win_ram():
    modulos = []
    for m in lista(win_inventario().get("ram")):
        cap = float(m.get("Capacity") or 0)
        if cap <= 0:
            continue
        gb = round(cap / 1024 ** 3, 1)
        rotulo = TIPOS_SMBIOS.get(m.get("SMBIOSMemoryType"), "")
        tipo = rotulo if rotulo in ("DDR3", "DDR4", "DDR5") else "outro"
        fab = limpo(m.get("Manufacturer"))
        if fab and re.fullmatch(r"[0-9A-Fa-f]+", fab):
            fab = None  # código JEDEC cru, sem nome legível
        veloc = f"{m['Speed']} MT/s" if m.get("Speed") else None
        modulos.append(("RAM", f"{gb:g} GB {rotulo or 'RAM'}" + (f" · {fab}" if fab else ""),
                        {"capacidade_gb": gb, "tipo_memoria": tipo, "fabricante": fab,
                         "velocidade": veloc, "slot": limpo(m.get("DeviceLocator"))}))
    if modulos:
        return modulos
    total = float((win_inventario().get("cs") or {}).get("TotalPhysicalMemory") or 0)
    gb = round(total / 1024 ** 3, 1)
    return [("RAM", f"~{gb:g} GB (módulos não identificados pelo Windows)",
             {"capacidade_gb": gb, "tipo_memoria": "outro", "identificacao_parcial": True})]


_win_discos = {}  # dispositivo -> leitura do Windows, usada em testar_disco


def win_discos(incluir_usb: bool):
    res, ignorados = [], []
    for d in sorted(lista(win_inventario().get("disks")), key=lambda d: str(d.get("DeviceId"))):
        dev = f"PhysicalDrive{d.get('DeviceId')}"
        nome = limpo(d.get("FriendlyName")) or "modelo não informado"
        barramento, midia = str(d.get("BusType") or ""), str(d.get("MediaType") or "")
        if barramento == "USB" and not incluir_usb:
            ignorados.append(f"{dev} ({nome}, USB) ignorado: use --incluir-usb para incluí-lo")
            continue
        tamanho = float(d.get("Size") or 0)
        if tamanho < 1e9:
            continue
        if barramento == "NVMe":
            tipo = "NVMe"
        elif midia in ("HDD", "SSD"):
            tipo = midia
        else:
            tipo = "SSD" if "ssd" in nome.lower() else "HDD"
        gb = round(tamanho / 1e9, 1)
        _win_discos[dev] = d
        res.append(("Disco", f"{tipo} {gb:g} GB · {nome}",
                    {"dispositivo": dev, "tipo_disco": tipo, "capacidade_gb": gb, "modelo": nome,
                     "serial": (limpo(d.get("SerialNumber")) or "").rstrip(".") or None,
                     "barramento": barramento or None}))
    return res, ignorados


def win_gpu():
    res = []
    for g in lista(win_inventario().get("gpu")):
        nome = limpo(g.get("Name"))
        if not nome or re.search(r"microsoft (basic|remote) display", nome.lower()):
            continue
        fab = "NVIDIA" if "nvidia" in nome.lower() else ("AMD" if re.search(r"amd|ati |radeon", nome.lower()) else "outro")
        res.append(("GPU", nome, {"modelo": nome, "fabricante": fab}))
    return res


def win_placa():
    w = win_inventario()
    b = w.get("board") or {}
    fab, modelo = limpo(b.get("Manufacturer")), limpo(b.get("Product"))
    if not (fab or modelo):
        return []
    desc = " ".join(x for x in (fab, modelo) if x)
    return [("Placa-mãe", desc, {"fabricante": fab, "modelo": modelo,
                                 "bios": limpo((w.get("bios") or {}).get("SMBIOSBIOSVersion"))})]


def win_bateria():
    w = win_inventario()
    if not w.get("bat_present"):
        return []
    cheia = sum(float(b.get("FullChargedCapacity") or 0) for b in lista(w.get("bat_full")))
    projeto = sum(float(b.get("DesignedCapacity") or 0) for b in lista(w.get("bat_design")))
    saude_pct = round(cheia / projeto * 100) if cheia and projeto else None
    ciclos = sum(int(b.get("CycleCount") or 0) for b in lista(w.get("bat_cycles"))) or None  # 0 = não informado
    return [("Bateria", "Bateria" + (f" · {saude_pct}% da capacidade original" if saude_pct is not None else ""),
             {"saude_capacidade_pct": saude_pct, "ciclos": ciclos})]


# --------------------------------------------------------------------------
# Inventário
# --------------------------------------------------------------------------
def inv_sistema() -> dict:
    if WINDOWS:
        return win_sistema()

    def dmi(nome):
        return ler(f"/sys/class/dmi/id/{nome}") or None

    virt = ""
    if tem("systemd-detect-virt"):
        virt = sh(["systemd-detect-virt"])[1].strip()
    virtual = bool(virt) and virt != "none"
    return {
        "fabricante": dmi("sys_vendor") or dmi("board_vendor"),
        "modelo": dmi("product_name") or dmi("board_name"),
        "serial": dmi("product_serial"),
        "bios": dmi("bios_version"),
        "arquitetura": platform.machine(),
        "sistema_operacional_de_diagnostico": platform.system() + " " + platform.release(),
        "virtual": virtual,
        "tipo_virtualizacao": virt if virtual else None,
    }


def inv_cpu():
    if WINDOWS:
        return win_cpu()
    kv = {}
    for linha in sh(["lscpu"])[1].splitlines():
        if ":" in linha:
            k, v = linha.split(":", 1)
            kv[k.strip()] = v.strip()
    modelo = kv.get("Model name")
    if not modelo:
        for linha in ler("/proc/cpuinfo").splitlines():
            if linha.lower().startswith(("model name", "hardware", "cpu model")):
                modelo = linha.split(":", 1)[1].strip()
                break
    modelo = modelo or platform.processor() or "Processador não identificado"
    soquetes = int(num(kv.get("Socket(s)"), 1) or 1)
    nucleos = int((num(kv.get("Core(s) per socket"), 0) or 0) * soquetes) or None
    threads = int(num(kv.get("CPU(s)"), os.cpu_count() or 0) or 0) or None
    desc = modelo + (f" · {nucleos} núcleos" if nucleos else "")
    return [("CPU", desc, {"modelo": modelo, "soquetes": soquetes, "nucleos": nucleos, "threads": threads})]


def inv_ram():
    if WINDOWS:
        return win_ram()
    modulos = []
    if tem("dmidecode"):
        rc, out, _ = sh(["dmidecode", "-t", "memory"])
        if rc == 0:
            for bloco in out.split("\n\n"):
                if "Memory Device" not in bloco:
                    continue
                campos = dict(re.findall(r"^\s*([A-Za-z ]+):\s*(.+)$", bloco, re.M))
                m = re.match(r"(\d+)\s*(MB|GB)", campos.get("Size", ""))
                if not m:
                    continue  # slot vazio
                gb = int(m.group(1)) / (1024 if m.group(2) == "MB" else 1)
                tipo = campos.get("Type", "").strip()
                tipo = tipo if re.match(r"DDR\d", tipo) else "outro"
                fab = campos.get("Manufacturer", "").strip()
                fab = "" if fab.lower() in ("", "unknown", "not specified", "undefined") else fab
                veloc = campos.get("Speed", "").strip()
                modulos.append((
                    "RAM",
                    f"{gb:g} GB {tipo}" + (f" · {fab}" if fab else ""),
                    {"capacidade_gb": gb, "tipo_memoria": tipo, "fabricante": fab or None,
                     "velocidade": veloc or None, "slot": campos.get("Locator", "").strip() or None},
                ))
    if modulos:
        return modulos
    total_kb = num(re.sub(r"\D+", " ", next((l for l in ler("/proc/meminfo").splitlines() if l.startswith("MemTotal")), "")), 0) or 0
    gb = round(total_kb / 1024 / 1024, 1)
    if not tem("dmidecode"):
        motivo = "dmidecode não instalado"
    elif not eh_root():
        motivo = "rode como root para o dmidecode ler os módulos"
    else:
        motivo = "dmidecode sem dados: máquina virtual ou DMI indisponível"
    return [("RAM", f"~{gb:g} GB (módulos não identificados: {motivo})",
             {"capacidade_gb": gb, "tipo_memoria": "outro", "identificacao_parcial": True})]


def inv_discos(incluir_usb: bool):
    if WINDOWS:
        return win_discos(incluir_usb)
    ignorados = []
    rc, out, _ = sh(["lsblk", "-J", "-b", "-d", "-o", "NAME,MODEL,SERIAL,SIZE,ROTA,TYPE,TRAN"])
    if not out:
        return [], ["lsblk indisponível: discos não inventariados"]
    try:
        devs = json.loads(out).get("blockdevices", [])
    except ValueError:
        return [], ["saída do lsblk ilegível: discos não inventariados"]
    res = []
    for d in devs:
        nome = d.get("name") or ""
        if d.get("type") != "disk" or nome.startswith(("loop", "ram", "zram", "sr")):
            continue
        if (d.get("tran") == "usb") and not incluir_usb:
            ignorados.append(f"/dev/{nome} (USB) ignorado: provável mídia de boot; use --incluir-usb para incluí-lo")
            continue
        tamanho = float(d.get("size") or 0)
        if tamanho < 1e9:
            if tamanho > 0:
                ignorados.append(f"/dev/{nome} ignorado: menos de 1 GB")
            continue
        rota = str(d.get("rota")).lower() in ("1", "true")
        tipo = "NVMe" if nome.startswith("nvme") else ("HDD" if rota else "SSD")
        gb = round(float(d.get("size") or 0) / 1e9, 1)
        modelo = (d.get("model") or "").strip() or "modelo não informado"
        res.append((
            "Disco",
            f"{tipo} {gb:g} GB · {modelo}",
            {"dispositivo": f"/dev/{nome}", "tipo_disco": tipo, "capacidade_gb": gb,
             "modelo": modelo, "serial": (d.get("serial") or "").strip() or None},
        ))
    return res, ignorados


def inv_gpu():
    if WINDOWS:
        return win_gpu()
    res = []
    if not tem("lspci"):
        return res
    for linha in sh(["lspci"])[1].splitlines():
        m = re.match(r"\S+\s+(VGA compatible controller|3D controller|Display controller):\s*(.+)", linha)
        if m:
            nome = re.sub(r"\s*\(rev [0-9a-f]+\)$", "", m.group(2)).strip()
            fab = "NVIDIA" if "nvidia" in nome.lower() else ("AMD" if re.search(r"amd|ati |radeon", nome.lower()) else "outro")
            res.append(("GPU", nome, {"modelo": nome, "fabricante": fab}))
    return res


def inv_placa():
    if WINDOWS:
        return win_placa()

    def dmi(n):
        return ler(f"/sys/class/dmi/id/{n}") or None
    fab, modelo = dmi("board_vendor"), dmi("board_name")
    if not (fab or modelo):
        return []
    desc = " ".join(x for x in (fab, modelo) if x)
    return [("Placa-mãe", desc, {"fabricante": fab, "modelo": modelo, "bios": dmi("bios_version")})]


def inv_bateria():
    if WINDOWS:
        return win_bateria()
    res = []
    for bat in sorted(Path("/sys/class/power_supply").glob("BAT*")):
        cheia = num(ler(bat / "energy_full") or ler(bat / "charge_full"))
        projeto = num(ler(bat / "energy_full_design") or ler(bat / "charge_full_design"))
        saude = round(cheia / projeto * 100) if cheia and projeto else None
        ciclos = num(ler(bat / "cycle_count"))
        res.append(("Bateria", f"Bateria {bat.name}" + (f" · {saude}% da capacidade original" if saude is not None else ""),
                    {"saude_capacidade_pct": saude, "ciclos": int(ciclos) if ciclos else None}))
    return res


# --------------------------------------------------------------------------
# Testes de saúde
# --------------------------------------------------------------------------
def teste(nome, resultado, detalhe):
    return {"nome": nome, "resultado": resultado, "detalhe": detalhe}


def saude(status, nota, testes):
    return {"status": status, "nota": nota, "testes": testes}


def smart_json(dev):
    if not tem("smartctl"):
        return None, "smartctl não instalado (pacote smartmontools)"
    _, out, _ = sh(["smartctl", "-j", "-a", dev], timeout=90)
    if not out:
        return None, "smartctl sem saída (rode como root?)"
    try:
        d = json.loads(out)
    except ValueError:
        return None, "saída SMART ilegível"
    if not any(k in d for k in ("smart_status", "ata_smart_attributes", "nvme_smart_health_information_log")):
        msgs = "; ".join(m.get("string", "") for m in d.get("smartctl", {}).get("messages", []))
        return None, msgs or "sem dados SMART disponíveis"
    return d, ""


def testar_disco_windows(c, cfg):
    """Saúde pelo Windows: HealthStatus (falha prevista do SMART) e contadores de confiabilidade."""
    d = _win_discos.get(c["detalhes"]["dispositivo"], {})
    tipo = c["detalhes"]["tipo_disco"]
    testes, nota = [], 100
    falha = atencao = False
    estado = d.get("HealthStatus")
    if estado == "Unhealthy":
        falha = True
        testes.append(teste("Saúde (Windows/SMART)", "falha", "O Windows marca o disco como Unhealthy (falha prevista)"))
    elif estado == "Warning":
        atencao = True
        nota -= 30
        testes.append(teste("Saúde (Windows/SMART)", "atencao", "O Windows marca o disco com alerta (Warning)"))
    elif estado == "Healthy":
        testes.append(teste("Saúde (Windows/SMART)", "ok", "O Windows reporta o disco como saudável"))
    horas = temp = desgaste = None
    if d.get("Counters"):
        horas = d.get("PowerOnHours")
        temp = d.get("Temperature") or None
        if tipo != "HDD":
            desgaste = d.get("Wear")
        erros = int(d.get("ReadErrorsUncorrected") or 0) + int(d.get("WriteErrorsUncorrected") or 0)
        if erros:
            atencao = True
            nota -= 30
            testes.append(teste("Erros não corrigidos", "atencao", f"{erros} erros de leitura/escrita não corrigidos"))
    else:
        testes.append(teste("Contadores de confiabilidade", "nao_testado",
                            "Rode o PowerShell como administrador para ler horas de uso, desgaste e erros"))
    if not estado and not d.get("Counters"):
        c["saude"] = saude("nao_testado", None, testes)
        return
    fechar_disco(c, cfg, tipo, testes, nota, falha, atencao, horas, temp, desgaste)


def testar_disco(c, cfg):
    if WINDOWS:
        return testar_disco_windows(c, cfg)
    d, erro = smart_json(c["detalhes"]["dispositivo"])
    if d is None:
        c["saude"] = saude("nao_testado", None, [teste("SMART", "nao_testado", erro)])
        return
    tipo = c["detalhes"]["tipo_disco"]
    testes, nota = [], 100
    falha = atencao = False

    passou = d.get("smart_status", {}).get("passed")
    if passou is False:
        falha = True
        testes.append(teste("SMART geral", "falha", "Disco reprovado na autoavaliação SMART"))
    elif passou is True:
        testes.append(teste("SMART geral", "ok", "Autoavaliação SMART aprovada"))

    horas = d.get("power_on_time", {}).get("hours")
    temp = d.get("temperature", {}).get("current")
    desgaste = None

    if "nvme_smart_health_information_log" in d:
        log = d["nvme_smart_health_information_log"]
        desgaste = log.get("percentage_used")
        if log.get("critical_warning"):
            falha = True
            testes.append(teste("Alerta crítico NVMe", "falha", f"critical_warning={log['critical_warning']}"))
        if log.get("media_errors"):
            falha = True
            testes.append(teste("Erros de mídia", "falha", f"{log['media_errors']} erros de mídia"))
        horas = log.get("power_on_hours", horas)
    else:
        attrs = {a.get("id"): a for a in d.get("ata_smart_attributes", {}).get("table", [])}

        def raw(i):
            a = attrs.get(i)
            return a["raw"]["value"] if a else None

        realoc, pend, offl = raw(5), raw(197), raw(198)
        if pend:
            falha = True
            testes.append(teste("Setores pendentes", "falha", f"{pend} setores pendentes"))
        if offl:
            falha = True
            testes.append(teste("Setores incorrigíveis", "falha", f"{offl} setores incorrigíveis"))
        if realoc:
            atencao = True
            nota -= 30
            testes.append(teste("Setores realocados", "atencao", f"{realoc} setores realocados"))
        if tipo == "SSD":
            for i in (177, 231, 233):
                a = attrs.get(i)
                if a and isinstance(a.get("value"), int) and a["value"] <= 100:
                    desgaste = 100 - a["value"]
                    break
    fechar_disco(c, cfg, tipo, testes, nota, falha, atencao, horas, temp, desgaste)


def fechar_disco(c, cfg, tipo, testes, nota, falha, atencao, horas, temp, desgaste):
    """Parte comum (Linux e Windows): desgaste, tempo de uso e nota final do disco."""
    lim = cfg["limites"]
    if desgaste is not None:
        nota = min(nota, 100 - int(desgaste))
        if desgaste >= lim["ssd_desgaste_max_pct"]:
            atencao = True
            testes.append(teste("Desgaste", "atencao", f"{desgaste}% da vida útil consumida"))
        else:
            testes.append(teste("Desgaste", "ok", f"{desgaste}% da vida útil consumida"))
    limite_h = lim["hdd_horas_max"] if tipo == "HDD" else lim["disco_horas_max"]
    if horas is not None:
        if horas > limite_h:
            atencao = True
            nota -= 15
            testes.append(teste("Tempo de uso", "atencao", f"{horas} h ligado (limite de referência {limite_h} h)"))
        else:
            testes.append(teste("Tempo de uso", "ok", f"{horas} h ligado"))
    c["detalhes"].update({"horas_ligado": horas, "temperatura_c": temp, "desgaste_pct": desgaste})
    if falha:
        c["saude"] = saude("falha", 0, testes)
    else:
        c["saude"] = saude("atencao" if atencao else "ok", max(0, min(100, nota)), testes)


_memtest_cache = {}


def memtest_basico(mb):
    """Teste básico de RAM em Python (sem memtester): padrões fixos e dados dependentes do endereço.
    Menos rigoroso que o memtester ou o memtest86+: roda em memória virtual de um processo comum."""
    bloco = 1024 * 1024
    n = max(1, int(mb))
    try:
        buf = bytearray(n * bloco)
    except MemoryError:
        return ("nao_testado", f"sem memória livre para alocar {mb} MB")
    mv = memoryview(buf)
    for padrao in (0x00, 0xFF, 0xAA, 0x55):
        ref = bytes([padrao]) * bloco
        for i in range(n):
            mv[i * bloco:(i + 1) * bloco] = ref
        for i in range(n):
            if mv[i * bloco:(i + 1) * bloco] != ref:
                return ("falha", f"divergência no padrão {padrao:#04x} (bloco {i} de {n})")
    base = os.urandom(bloco)
    def conteudo(i):
        k = (i * 4099) % bloco
        return base[k:] + base[:k]
    for i in range(n):
        mv[i * bloco:(i + 1) * bloco] = conteudo(i)
    for i in range(n):
        if mv[i * bloco:(i + 1) * bloco] != conteudo(i):
            return ("falha", f"divergência em dados dependentes do endereço (bloco {i} de {n})")
    return ("ok", f"teste básico em Python: {mb} MB sem erros (padrões fixos e dados por endereço)")


def memtest(mb):
    """Devolve (status, detalhe, rigoroso). rigoroso=True só para o memtester."""
    if "r" in _memtest_cache:
        return _memtest_cache["r"]
    if mb <= 0:
        r = ("nao_testado", "teste de RAM desativado (--memtest 0)", False)
    elif tem("memtester"):
        rc, out, err = sh(["memtester", f"{mb}M", "1"], timeout=900)
        if rc == 0:
            r = ("ok", f"memtester: amostra de {mb} MB sem erros", True)
        elif rc == 1 or rc is None:
            st, det = memtest_basico(mb)
            r = (st, "memtester não conseguiu travar a memória (rode como root); usado o " + det, False)
        else:
            r = ("falha", f"memtester reportou erros (código {rc})", True)
    elif WINDOWS:
        st, det = memtest_basico(mb)
        r = (st, det + ". Para teste rigoroso use o Diagnóstico de Memória do Windows (mdsched) ou memtest86+ no boot", False)
    else:
        st, det = memtest_basico(mb)
        r = (st, "memtester não instalado; " + det + ". Para teste rigoroso instale o memtester ou use memtest86+ no boot", False)
    _memtest_cache["r"] = r
    return r


def testar_ram(c, cfg, mb):
    status, det, rigoroso = memtest(mb)
    nota = 0 if status == "falha" else (100 if (status == "ok" and rigoroso) else None)
    c["saude"] = saude(status, nota, [teste("Teste de RAM", status, det + " (teste agregado de toda a memória)")])


def temperatura_max():
    temps = [num(ler(z)) for z in Path("/sys/class/thermal").glob("thermal_zone*/temp")]
    temps = [t / 1000 for t in temps if t and t > 0]
    return max(temps) if temps else None


def _carga_cpu(args):
    """Carga determinística: cada passada deve dar exatamente o mesmo resultado."""
    import hashlib
    segundos, ref = args
    fim = time.time() + segundos
    passadas = 0
    while True:
        x = 1.0
        for i in range(60000):
            x = (x * 1.0000001 + (i % 7)) % 1000003.0
        h = b"triagem"
        for _ in range(3000):
            h = hashlib.sha256(h).digest()
        res = (round(x, 6), h.hex())
        if ref is None:
            return res
        if res != ref:
            return ("DIVERGENCIA", passadas)
        passadas += 1
        if time.time() >= fim:
            return ("OK", passadas)


def testar_cpu(c, cfg, segundos):
    t0 = temperatura_max()
    testes = []
    status = "ok"
    nota = None
    if segundos <= 0:
        testes.append(teste("Identificação", "ok", "Processador identificado; teste de estresse desativado (--cpu-teste 0)."))
    elif tem("stress-ng"):
        rc, out, err = sh(["stress-ng", "--cpu", "0", "--cpu-method", "matrixprod", "--verify", "-t", f"{segundos}s"], timeout=segundos + 120)
        if rc == 0:
            nota = 100
            testes.append(teste("Estresse de CPU", "ok", f"stress-ng (matrixprod, com verificação) por {segundos} s, sem erros"))
        elif rc is None:
            testes.append(teste("Estresse de CPU", "nao_testado", "stress-ng não pôde ser executado"))
        else:
            status, nota = "falha", 0
            testes.append(teste("Estresse de CPU", "falha", f"stress-ng reportou falha (código {rc})"))
    else:
        import multiprocessing
        nuc = os.cpu_count() or 1
        ref = _carga_cpu((0, None))
        try:
            with multiprocessing.Pool(nuc) as pool:
                resultados = pool.map(_carga_cpu, [(segundos, ref)] * nuc)
            erros = [r for r in resultados if r[0] != "OK"]
            if erros:
                status, nota = "falha", 0
                testes.append(teste("Estresse de CPU", "falha", "Resultado de cálculo divergente sob carga (teste básico em Python)"))
            else:
                total = sum(r[1] for r in resultados)
                testes.append(teste("Estresse de CPU", "ok", f"teste básico em Python: {nuc} threads por {segundos} s, {total} passadas sem divergência (não substitui stress-ng)"))
        except Exception as e:  # noqa: BLE001
            testes.append(teste("Estresse de CPU", "nao_testado", f"não foi possível executar a carga: {e}"))
    t1 = temperatura_max()
    if t1 is not None:
        lim = 95
        if t1 > lim and status == "ok":
            status = "atencao"
        testes.append(teste("Temperatura", "atencao" if t1 > lim else "ok", f"{t1:.0f} °C no fim do teste" + (f" (antes: {t0:.0f} °C)" if t0 is not None else "")))
    if all(t["resultado"] == "nao_testado" for t in testes if t["nome"] != "Temperatura") and testes:
        status = "nao_testado"
    c["saude"] = saude(status, nota, testes)


def testar_gpu(c, cfg, gpus_nvidia):
    if c["detalhes"]["fabricante"] == "NVIDIA" and tem("nvidia-smi") and gpus_nvidia:
        linha = gpus_nvidia.pop(0)
        temp = num(linha[2])
        ecc = num(linha[3], 0) or 0
        testes, status = [], "ok"
        c["detalhes"].update({"memoria_mib": num(linha[1]), "temperatura_c": temp})
        if ecc > 0:
            status = "falha"
            testes.append(teste("Erros ECC", "falha", f"{int(ecc)} erros não corrigidos"))
        if temp and temp > cfg["limites"]["gpu_temp_max_c"]:
            status = "atencao" if status == "ok" else status
            testes.append(teste("Temperatura", "atencao", f"{temp:.0f} °C em repouso"))
        if not testes:
            testes.append(teste("nvidia-smi", "ok", "GPU respondendo; sem erros ECC reportados"))
        c["saude"] = saude(status, {"ok": 100, "atencao": 70, "falha": 0}[status], testes)
    else:
        c["saude"] = saude("nao_testado", None, [teste("Teste de GPU", "nao_testado", "Sem ferramenta de teste para esta GPU (nvidia-smi)")])


def redfish_get(base, caminho, usuario, senha, inseguro, timeout=15):
    import base64
    import ssl
    url = base.rstrip("/") + caminho
    req = urlrequest.Request(url, headers={"Accept": "application/json"})
    if usuario:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{usuario}:{senha or ''}".encode()).decode())
    ctx = ssl._create_unverified_context() if (url.startswith("https") and inseguro) else None
    with urlrequest.urlopen(req, timeout=timeout, context=ctx) as r:
        return json.loads(r.read().decode("utf-8"))


def redfish_saude(rf):
    """Lê a saúde reportada pela BMC via Redfish (somente leitura). Devolve (status, nota, testes)."""
    def get(caminho):
        return redfish_get(rf["url"], caminho, rf.get("usuario"), rf.get("senha"), rf.get("inseguro"))

    def saude_de(obj):
        st = obj.get("Status") or {}
        return st.get("Health"), st.get("HealthRollup") or st.get("Health"), st.get("State")

    def membros(colecao, limite=64):
        if not colecao or "@odata.id" not in colecao:
            return []
        itens = (get(colecao["@odata.id"]).get("Members") or [])[:limite]
        return [get(m["@odata.id"]) for m in itens if "@odata.id" in m]

    raiz = get("/redfish/v1/Systems")
    ids = [m["@odata.id"] for m in raiz.get("Members", []) if "@odata.id" in m]
    if not ids:
        raise ValueError("a BMC não lista nenhum sistema em /redfish/v1/Systems")
    sistema = get(ids[0])
    saude_sis, rollup, _ = saude_de(sistema)
    problemas = []
    for rotulo, colecao in (("Processador", sistema.get("Processors")), ("Memória", sistema.get("Memory"))):
        for obj in membros(colecao):
            h, _, estado = saude_de(obj)
            if estado == "Absent":
                continue
            if h not in (None, "OK"):
                problemas.append(f"{rotulo} {obj.get('Name') or obj.get('Id')}: {h}")
    for ctrl in membros(sistema.get("Storage")):
        for ref in (ctrl.get("Drives") or [])[:64]:
            if "@odata.id" not in ref:
                continue
            obj = get(ref["@odata.id"])
            h, _, estado = saude_de(obj)
            if estado != "Absent" and h not in (None, "OK"):
                problemas.append(f"Disco {obj.get('Name') or obj.get('Id')}: {h}")
    testes = [teste("Redfish: sistema", "ok" if saude_sis in (None, "OK") else ("falha" if saude_sis == "Critical" else "atencao"),
                    f"Saúde do sistema: {saude_sis or 'não informada'} (agregada: {rollup or 'não informada'})")]
    for p in problemas:
        testes.append(teste("Redfish: componente", "falha" if p.endswith("Critical") else "atencao", p))
    if saude_sis == "Critical":
        return "falha", 0, testes
    if saude_sis not in (None, "OK") or problemas:
        return "atencao", 60, testes
    return "ok", 100, testes


def testar_placa(c, cfg, redfish=None):
    extra = []
    if redfish:
        try:
            st, nota, testes = redfish_saude(redfish)
            c["saude"] = saude(st, nota, testes)
            return
        except Exception as e:  # noqa: BLE001
            extra.append(teste("Redfish", "nao_testado", f"não consegui ler a BMC: {e}"))
    if tem("ipmitool"):
        rc, out, _ = sh(["ipmitool", "-c", "sdr"], timeout=60)
        if rc == 0 and out.strip():
            alertas = []
            for linha in out.splitlines():
                p = linha.split(",")
                if len(p) >= 4 and p[3].strip().lower() not in ("ok", "ns", ""):
                    alertas.append(p[0])
            if alertas:
                c["saude"] = saude("atencao", 60, extra + [teste("Sensores IPMI", "atencao", "Fora do normal: " + ", ".join(alertas[:5]))])
            else:
                c["saude"] = saude("ok", 100, extra + [teste("Sensores IPMI", "ok", "Todos os sensores legíveis estão normais")])
            return
    c["saude"] = saude("ok", None, extra + [teste("Identificação", "ok", "Placa identificada; sem leitura de sensores (IPMI/Redfish indisponíveis).")])


def testar_bateria(c, cfg):
    pct = c["detalhes"].get("saude_capacidade_pct")
    if pct is None:
        motivo = "Capacidade não informada pelo sistema"
        if WINDOWS and not eh_root():
            motivo += " (rode o PowerShell como administrador)"
        c["saude"] = saude("nao_testado", None, [teste("Capacidade", "nao_testado", motivo)])
        return
    minimo = cfg["limites"]["bateria_saude_min_pct"]
    status = "ok" if pct >= minimo else "atencao"
    c["saude"] = saude(status, max(0, min(100, int(pct))), [teste("Capacidade", status, f"{pct}% da capacidade original (mínimo de referência {minimo}%)")])


# --------------------------------------------------------------------------
# Veredito
# --------------------------------------------------------------------------
def veredito_peca(c, cfg):
    t, s, d = c["tipo"], c["saude"]["status"], c["detalhes"]
    lim, fa = cfg["limites"], cfg["fator_valor_atencao"]

    repasse = cfg.get("fator_repasse", 1.0)

    def rev(valor, motivo):
        valor = valor * repasse
        if s == "atencao":
            return {"destino": "revender", "motivo": motivo + " (com ressalva de saúde)", "valor_estimado_brl": round(valor * fa, 2)}
        return {"destino": "revender", "motivo": motivo, "valor_estimado_brl": round(valor, 2)}

    def rec(motivo, valor=None):
        return {"destino": "reciclar", "motivo": motivo,
                "valor_estimado_brl": cfg["reciclagem_outros_brl"] if valor is None else valor}

    def testar(motivo):
        return {"destino": "testar", "motivo": motivo, "valor_estimado_brl": None}

    if s == "falha":
        return rec("Falha nos testes: recuperar apenas o material")
    if s == "nao_testado" and t in ("RAM", "Disco", "GPU", "Bateria"):
        return testar("Sem teste de saúde: testar antes de decidir")
    if t == "CPU":
        return rev(cfg["cpu_brl"], "Processador funcional com mercado de usados")
    if t == "RAM":
        preco = cfg["ram_brl_por_gb"].get(d.get("tipo_memoria"), cfg["ram_brl_por_gb"]["outro"])
        return rev(d.get("capacidade_gb", 0) * preco, "Memória testada com mercado de usados")
    if t == "Disco":
        gb = d.get("capacidade_gb", 0)
        if d.get("sanitizacao") == "falhou":
            return rec("Sanitização falhou: refazer ou destruir fisicamente antes de qualquer destino")
        if d.get("sanitizacao") == "parcial":
            return rec("Sanitização parcial (Clear em SSD/NVMe): refazer com Purge ou destruir fisicamente")
        motivo_disco = ("Sanitizado e verificado: pronto para revenda" if d.get("sanitizado")
                        else "Revender após sanitização certificada")
        if d.get("tipo_disco") == "HDD":
            if (d.get("horas_ligado") or 0) > lim["hdd_horas_max"]:
                return rec("HDD com muitas horas de uso: reciclar")
            return rev(gb * cfg["hdd_brl_por_gb"], motivo_disco)
        return rev(gb * cfg["ssd_brl_por_gb"], motivo_disco)
    if t == "GPU":
        if d.get("fabricante") in ("NVIDIA", "AMD"):
            return rev(cfg["gpu_dedicada_brl"], "GPU funcional com mercado de usados")
        return rec("GPU sem mercado de revenda estimado: reciclar")
    if t == "Bateria":
        if (d.get("saude_capacidade_pct") or 0) >= lim["bateria_saude_min_pct"]:
            return rev(cfg["bateria_brl"], "Bateria com capacidade aceitável")
        return rec("Bateria degradada: encaminhar à reciclagem específica")
    if t == "Placa-mãe":
        return rec("Recuperar metais da placa (ouro, cobre, paládio)", cfg["reciclagem_placa_mae_brl"])
    return rec("Material para reciclagem")


def decidir_maquina(comps, cfg):
    def tipo(t):
        return [c for c in comps if c["tipo"] == t]

    criticos = tipo("CPU") + tipo("RAM") + tipo("Placa-mãe")
    if any(c["saude"]["status"] == "falha" for c in criticos):
        return {"destino": "desmontar_e_separar", "motivo": "Falha em componente crítico (CPU, RAM ou placa-mãe)"}
    if any(c["saude"]["status"] == "nao_testado" for c in criticos + tipo("Disco")):
        return {"destino": "pendente_testes", "motivo": "Há componentes sem teste de saúde; complete os testes antes de decidir"}
    gb = sum(c["detalhes"].get("capacidade_gb", 0) for c in tipo("RAM"))
    minimo = cfg["limites"]["ram_min_gb_reuso"]
    if gb < minimo:
        return {"destino": "desmontar_e_separar", "motivo": f"Memória total ({gb:g} GB) abaixo do mínimo de reuso ({minimo} GB)"}
    return {"destino": "reusar_inteira", "motivo": "CPU, RAM e placa-mãe sem falhas"}


def calcular_vereditos(dados, cfg):
    comps = dados["componentes"]
    for c in comps:
        c["veredito"] = veredito_peca(c, cfg)
    maq = decidir_maquina(comps, cfg)
    dados["destino_maquina"] = maq
    if maq["destino"] == "reusar_inteira":
        for c in comps:
            v = c["veredito"]
            if v["destino"] == "revender":
                v["destino"] = "reusar"
                v["motivo"] = "Permanece na máquina reutilizável (valor = referência de revenda da peça)"
            elif c["tipo"] == "Placa-mãe" and c["saude"]["status"] != "falha":
                v.update({"destino": "reusar", "motivo": "Permanece na máquina reutilizável", "valor_estimado_brl": None})
    pecas = {"reusar": 0, "revender": 0, "reciclar": 0, "testar": 0}
    valor_rec = valor_mat = 0.0
    co2_min = co2_max = None
    fatores = cfg.get("co2_g_por_gb") or {}
    for c in comps:
        v = c["veredito"]
        pecas[v["destino"]] = pecas.get(v["destino"], 0) + 1
        if v["destino"] in ("reusar", "revender"):
            valor_rec += v["valor_estimado_brl"] or 0
            d = c["detalhes"]
            chave = "RAM" if c["tipo"] == "RAM" else (("HDD" if d.get("tipo_disco") == "HDD" else "SSD") if c["tipo"] == "Disco" else None)
            gb = d.get("capacidade_gb")
            if chave in fatores and gb:
                co2_min = (co2_min or 0) + gb * fatores[chave]["min"] / 1000
                co2_max = (co2_max or 0) + gb * fatores[chave]["max"] / 1000
        elif v["destino"] == "reciclar":
            valor_mat += v["valor_estimado_brl"] or 0
    dados["totais"] = {
        "valor_recuperavel_brl": round(valor_rec, 2),
        "valor_material_brl": round(valor_mat, 2),
        "co2_evitado_kg": ({"min": round(co2_min, 2), "max": round(co2_max, 2),
                            "escopo": "RAM e discos reutilizados; supõe que cada peça evita a fabricação de uma nova"}
                           if co2_min is not None else None),
        "pecas": pecas,
    }


# --------------------------------------------------------------------------
# Passaporte (grava e envia cada etapa)
# --------------------------------------------------------------------------
class Passaporte:
    def __init__(self, saida: Path, enviar, cfg, rotulo):
        host = socket.gethostname()
        self.saida, self.enviar = saida, enviar
        self._avisou_envio = False
        self.dados = {
            "versao": VERSAO,
            "id": f"{re.sub(r'[^A-Za-z0-9_.-]', '_', host)}-{uuid.uuid4().hex[:6]}",
            "rotulo": rotulo, "host": host,
            "iniciado_em": agora(), "atualizado_em": agora(),
            "etapa": "inventario", "progresso": 0, "simulado": False,
            "sistema": {}, "componentes": [], "ignorados": [], "avisos": [],
            "destino_maquina": None, "totais": None,
            "sanitizacao": {
                "status": "nao_executada", "padrao": "NIST SP 800-88",
                "observacao": "Etapa em validação: este protótipo não apaga dados. Revenda de discos só após sanitização certificada.",
            },
            "premissas": {
                "aviso": cfg.get("_aviso", ""),
                "exemplos": [k for k, v in cfg.get("_origem", {}).items() if v == "exemplo"] or (
                    [] if cfg.get("_origem") else ["todos os valores (sem _origem em precos.json)"]),
                "referencias": cfg.get("_referencias", []),
            },
        }

    @classmethod
    def carregar(cls, caminho, enviar):
        p = cls.__new__(cls)
        p.arquivo = Path(caminho).resolve()
        p.saida = p.arquivo.parent
        p.enviar = enviar
        p._avisou_envio = False
        p.dados = json.loads(p.arquivo.read_text(encoding="utf-8"))
        return p

    def salvar(self, etapa=None, progresso=None):
        if etapa:
            self.dados["etapa"] = etapa
        if progresso is not None:
            self.dados["progresso"] = int(progresso)
        self.dados["atualizado_em"] = agora()
        destino = getattr(self, "arquivo", None) or (self.saida / f"{self.dados['id']}.json")
        tmp = destino.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.dados, ensure_ascii=False, indent=2), encoding="utf-8")
        for tentativa in range(40):  # no Windows, o painel pode estar lendo o arquivo neste instante
            try:
                tmp.replace(destino)
                break
            except PermissionError:
                if tentativa == 39:
                    raise
                time.sleep(0.05)
        if self.enviar:
            try:
                req = urlrequest.Request(
                    self.enviar.rstrip("/") + "/api/maquina",
                    data=json.dumps(self.dados).encode("utf-8"),
                    headers={"Content-Type": "application/json"}, method="POST")
                urlrequest.urlopen(req, timeout=4).read()
            except Exception as e:  # noqa: BLE001
                if not self._avisou_envio:
                    print(f"[aviso] não consegui enviar ao painel ({self.enviar}): {e}. Continuo salvando localmente.", file=sys.stderr)
                    self._avisou_envio = True
        return destino


# --------------------------------------------------------------------------
# Sanitização (NIST SP 800-88 Rev. 1): Clear e Purge
#
# ATENÇÃO: este comando APAGA DADOS de forma irreversível. Por padrão só
# simula. Os métodos de Purge (hdparm e nvme-cli) chamam ferramentas padrão,
# mas NÃO foram testados em hardware real por quem escreveu este protótipo:
# teste primeiro em um disco descartável.
# --------------------------------------------------------------------------
PADRAO_SAN = "NIST SP 800-88 Rev. 1"
AVISO_SAN = ("Registro gerado pelo protótipo Triagem. O processo ainda não foi validado por terceiro "
             "e este registro não substitui certificação acreditada.")
BLOCO_AMOSTRA = 1024 * 1024


def tamanho_dispositivo(caminho):
    fd = os.open(caminho, os.O_RDONLY)
    try:
        return os.lseek(fd, 0, os.SEEK_END)
    finally:
        os.close(fd)


def montagens_do_disco(dev):
    _, out, _ = sh(["lsblk", "-nr", "-o", "MOUNTPOINT", dev])
    return [l.strip() for l in out.splitlines() if l.strip()]


def discos_do_sistema():
    """Discos que contêm o sistema em uso (raiz, boot, mídia live): nunca podem ser apagados."""
    prot = set()
    for ponto in ("/", "/boot", "/boot/efi", "/run/live/medium", "/lib/live/mount/medium", "/cdrom"):
        rc, out, _ = sh(["findmnt", "-n", "-o", "SOURCE", "--target", ponto])
        fonte = out.strip().split("[")[0] if rc == 0 else ""
        if fonte.startswith("/dev/"):
            rc2, o2, _ = sh(["lsblk", "-no", "PKNAME", fonte])
            pai = (o2.strip().splitlines() or [""])[0] if rc2 == 0 else ""
            prot.add("/dev/" + (pai or Path(fonte).name))
    return prot


def escolher_offsets(tamanho, amostras=200, completo=False, borda=64 * 1024 * 1024):
    nb = max(1, (tamanho + BLOCO_AMOSTRA - 1) // BLOCO_AMOSTRA)
    if completo:
        return [i * BLOCO_AMOSTRA for i in range(nb)]
    por_borda = max(1, borda // BLOCO_AMOSTRA)
    idx = set(range(0, min(nb, por_borda))) | set(range(max(0, nb - por_borda), nb))
    rnd = random.SystemRandom()
    idx |= {rnd.randrange(nb) for _ in range(min(amostras, nb))}
    return [i * BLOCO_AMOSTRA for i in sorted(idx)]


def ler_amostras(caminho, tamanho, offsets):
    """Devolve {offset: (sha256, bloco_todo_zero)}."""
    res = {}
    fd = os.open(caminho, os.O_RDONLY)
    try:
        for off in offsets:
            os.lseek(fd, off, os.SEEK_SET)
            dado = os.read(fd, min(BLOCO_AMOSTRA, tamanho - off))
            res[off] = (hashlib.sha256(dado).hexdigest(), not dado.strip(b"\x00"))
    finally:
        os.close(fd)
    return res


def descartar_cache(caminho):
    sh(["blockdev", "--flushbufs", caminho])
    try:
        fd = os.open(caminho, os.O_RDONLY)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        os.close(fd)
    except (OSError, AttributeError):
        pass
    if eh_root():
        try:
            Path("/proc/sys/vm/drop_caches").write_text("3")
        except OSError:
            pass


def sobrescrever(caminho, tamanho, cb, bloco=4 * 1024 * 1024):
    zeros = bytes(bloco)
    escrito = 0
    fd = os.open(caminho, os.O_WRONLY)
    try:
        while escrito < tamanho:
            n = min(bloco, tamanho - escrito)
            w = os.write(fd, zeros if n == bloco else zeros[:n])
            if w <= 0:
                raise OSError("escrita interrompida")
            escrito += w
            cb(escrito, tamanho)
        os.fsync(fd)
    finally:
        os.close(fd)


def purge_ata(dev):
    if not tem("hdparm"):
        return False, "hdparm não instalado (pacote hdparm)"
    rc, out, _ = sh(["hdparm", "-I", dev], timeout=30)
    if rc != 0 or "Security:" not in out:
        return False, "disco não é ATA/SATA, não informa recursos de segurança ATA ou falta permissão"
    sec = out.split("Security:", 1)[1]
    if "SECURITY ERASE UNIT" not in sec:
        return False, "disco não informa suporte a ATA Secure Erase"
    if not re.search(r"\bnot\s+frozen", sec):
        return False, "disco congelado (frozen): suspenda e retome o computador ou reconecte o disco e tente de novo"
    if re.search(r"\n\s*enabled\b", sec) and not re.search(r"\bnot\s+enabled", sec):
        return False, "disco já tem senha ATA definida: não vou alterar"
    enhanced = "supported: enhanced erase" in sec
    senha = "Triagem"
    rc, _, err = sh(["hdparm", "--user-master", "u", "--security-set-pass", senha, dev], timeout=60)
    if rc != 0:
        return False, "não consegui definir a senha ATA temporária: " + err.strip()[:120]
    try:
        flag = "--security-erase-enhanced" if enhanced else "--security-erase"
        rc, _, err = sh(["hdparm", "--user-master", "u", flag, senha, dev], timeout=6 * 3600)
        if rc == 0:
            return True, "ATA " + ("Enhanced " if enhanced else "") + "Secure Erase concluído"
        return False, "ATA Secure Erase falhou: " + (err.strip()[:120] or f"código {rc}")
    finally:
        sh(["hdparm", "--user-master", "u", "--security-disable", senha, dev], timeout=60)


def purge_nvme(dev):
    if not tem("nvme"):
        return False, "nvme-cli não instalado (pacote nvme-cli)"
    rc, _, err = sh(["nvme", "format", dev, "--ses=1", "--force"], timeout=3600)
    if rc == 0:
        return True, "NVMe Format com Secure Erase Settings = 1 (apagamento dos dados do usuário) concluído"
    return False, "nvme format falhou: " + (err.strip()[:120] or f"código {rc}")


def planejar_metodos(tipo, metodo):
    if metodo == "clear":
        return ["clear"]
    if tipo == "NVMe":
        return ["purge_nvme"] + (["clear"] if metodo == "auto" else [])
    if tipo == "SSD":
        return ["purge_ata"] + (["clear"] if metodo == "auto" else [])
    return ["purge_ata"] if metodo == "purge" else ["clear"]  # HDD


def sanitizar_disco(comp, dev, metodo, operador, completo, cb):
    det = comp["detalhes"]
    tipo = det.get("tipo_disco")
    tamanho = tamanho_dispositivo(dev)
    reg = {"dispositivo": dev, "componente": comp["id"], "modelo": det.get("modelo"), "serial": det.get("serial"),
           "tipo_disco": tipo, "capacidade_bytes": tamanho, "padrao": PADRAO_SAN, "inicio": agora(), "fim": None,
           "operador": operador, "categoria": None, "metodo": None, "metodo_rotulo": None, "ferramenta": None,
           "tentativas": [], "verificacao": None, "resultado": "em_andamento", "progresso": 0,
           "observacao": "", "validado": False}
    offsets = escolher_offsets(tamanho, completo=completo)
    antes = ler_amostras(dev, tamanho, offsets)
    feito = None
    for passo in planejar_metodos(tipo, metodo):
        t0 = agora()
        if passo == "purge_ata":
            ok, msg = purge_ata(dev)
            info = ("ATA Secure Erase", "Purge", "hdparm")
        elif passo == "purge_nvme":
            ok, msg = purge_nvme(dev)
            info = ("NVMe Format (SES=1)", "Purge", "nvme-cli")
        else:
            try:
                sobrescrever(dev, tamanho, cb)
                ok, msg = True, "Sobrescrita com zeros em 1 passagem"
            except OSError as e:
                ok, msg = False, f"erro de escrita: {e}"
            info = ("Sobrescrita (1 passagem de zeros)", "Clear", "triagem.py")
        reg["tentativas"].append({"metodo": passo, "ok": ok, "detalhe": msg, "em": t0})
        if ok:
            feito = (passo,) + info
            break
    if feito is None:
        reg["resultado"] = "falhou"
        reg["observacao"] = "Nenhum método concluiu. Veja as tentativas. Refaça ou destrua fisicamente."
    else:
        passo, rotulo, categoria, ferramenta = feito
        reg.update({"metodo": passo, "metodo_rotulo": rotulo, "categoria": categoria, "ferramenta": ferramenta})
        descartar_cache(dev)
        depois = ler_amostras(dev, tamanho, offsets)
        falhas = com_dados = 0
        for off in offsets:
            h0, z0 = antes[off]
            h1, z1 = depois[off]
            if not z0:
                com_dados += 1
            if categoria == "Clear":
                falhas += 0 if z1 else 1
            elif (not z0) and h0 == h1:
                falhas += 1
        reg["verificacao"] = {"metodo": "amostragem", "amostras": len(offsets), "amostras_com_dados_antes": com_dados,
                              "bytes_por_amostra": BLOCO_AMOSTRA, "completo": completo, "falhas": falhas, "ok": falhas == 0}
        if falhas:
            reg["resultado"] = "falhou"
            reg["observacao"] = f"Verificação por amostragem encontrou {falhas} bloco(s) não apagado(s)."
        elif categoria == "Clear" and tipo in ("SSD", "NVMe"):
            reg["resultado"] = "parcial"
            reg["observacao"] = ("Sobrescrita em SSD/NVMe não garante apagar todas as células (over-provisioning, blocos "
                                 "realocados). Refaça com Purge (ATA Secure Erase ou NVMe Format) ou destrua fisicamente.")
        else:
            reg["resultado"] = "concluida"
            reg["observacao"] = "Apagamento concluído e verificado por amostragem."
            if categoria == "Clear":
                reg["observacao"] += " Clear não alcança áreas ocultas (HPA/DCO) nem setores já realocados."
    reg["fim"] = agora()
    reg["progresso"] = 100
    corpo = json.dumps(reg, sort_keys=True, ensure_ascii=False)
    reg["integridade_sha256"] = hashlib.sha256(corpo.encode("utf-8")).hexdigest()
    return reg


def agregar_status_sanitizacao(dados):
    regs = {r["componente"]: r for r in dados["sanitizacao"].get("discos", [])}
    discos = [c for c in dados["componentes"] if c["tipo"] == "Disco"]
    if any(r.get("resultado") == "em_andamento" for r in regs.values()):
        return "em_andamento"
    if not regs:
        return "nao_executada"
    res = [regs.get(c["id"], {}).get("resultado") for c in discos]
    if res and all(r == "concluida" for r in res):
        return "concluida"
    if any(r in ("concluida", "parcial") for r in res):
        return "parcial"
    return "falhou"


def escrever_certificado(pasta, passaporte_id, reg):
    pasta.mkdir(parents=True, exist_ok=True)
    ident = reg.get("serial") or Path(reg["dispositivo"]).name
    nome = f"{passaporte_id}__{re.sub(r'[^A-Za-z0-9_.-]', '_', str(ident))}"
    (pasta / f"{nome}.json").write_text(json.dumps(reg, ensure_ascii=False, indent=2), encoding="utf-8")
    ver = reg.get("verificacao") or {}
    linhas = [
        "REGISTRO DE SANITIZAÇÃO DE MÍDIA (protótipo Triagem · Aratiri)",
        "=" * 62,
        f"Passaporte:      {passaporte_id}",
        f"Dispositivo:     {reg['dispositivo']}  ({reg.get('tipo_disco')}, {reg['capacidade_bytes'] / 1e9:.1f} GB)",
        f"Modelo / serial: {reg.get('modelo')} / {reg.get('serial') or 'não legível'}",
        f"Padrão:          {reg['padrao']}",
        f"Categoria:       {reg.get('categoria') or '—'}",
        f"Método:          {reg.get('metodo_rotulo') or '—'} (ferramenta: {reg.get('ferramenta') or '—'})",
        f"Início / fim:    {reg['inicio']} / {reg['fim']}",
        f"Operador:        {reg.get('operador') or 'não informado'}",
        f"Verificação:     {ver.get('amostras', 0)} amostras de {ver.get('bytes_por_amostra', 0) // 1024} KiB"
        f"{' (disco inteiro)' if ver.get('completo') else ''}; falhas: {ver.get('falhas', '—')}",
        f"RESULTADO:       {reg['resultado'].upper()}",
        f"Observação:      {reg['observacao']}",
        "",
        "Tentativas:",
    ] + [f"  - {t['metodo']}: {'ok' if t['ok'] else 'falhou'} · {t['detalhe']}" for t in reg["tentativas"]] + [
        "",
        f"Integridade (SHA-256 do registro JSON): {reg.get('integridade_sha256')}",
        "",
        "AVISO: " + AVISO_SAN,
    ]
    (pasta / f"{nome}.txt").write_text("\n".join(linhas) + "\n", encoding="utf-8")
    return pasta / f"{nome}.txt"


def cmd_sanitizar(args):
    if WINDOWS:
        sys.exit("A sanitização só roda no Linux (pendrive), nunca no Windows em uso. Nada foi apagado.")
    cfg = carregar_precos(args.precos)
    arq = Path(args.passaporte)
    if not arq.exists():
        sys.exit(f"Passaporte não encontrado: {arq}. Rode o scan antes.")
    p = Passaporte.carregar(arq, args.enviar)
    dados = p.dados
    protegidos = set() if args.teste_arquivo else discos_do_sistema()
    alvos = []
    for dev in args.disco:
        comp = next((c for c in dados["componentes"] if c["tipo"] == "Disco" and c["detalhes"].get("dispositivo") == dev), None)
        if comp is None and args.teste_arquivo:
            comp = {"id": f"t{len(alvos) + 1}", "tipo": "Disco", "descricao": f"Arquivo de teste {dev}",
                    "detalhes": {"dispositivo": dev, "tipo_disco": "HDD", "modelo": "arquivo de teste", "serial": None},
                    "saude": saude("ok", None, []), "veredito": None}
            dados["componentes"].append(comp)
        if comp is None:
            sys.exit(f"{dev} não consta no passaporte. Rode o scan nesta máquina antes de sanitizar.")
        if args.teste_arquivo:
            if not Path(dev).is_file():
                sys.exit(f"{dev}: --teste-arquivo exige um arquivo comum.")
        else:
            import stat
            try:
                if not stat.S_ISBLK(os.stat(dev).st_mode):
                    sys.exit(f"{dev} não é um dispositivo de bloco. Recusado.")
            except OSError as e:
                sys.exit(f"{dev}: {e}")
            if dev in protegidos:
                sys.exit(f"{dev} contém o sistema em uso (raiz, boot ou mídia live). Recusado.")
            montagens = montagens_do_disco(dev)
            if montagens:
                sys.exit(f"{dev} tem partições montadas ({', '.join(montagens)}). Desmonte antes. Recusado.")
            if not eh_root():
                sys.exit("A sanitização exige root (sudo).")
        alvos.append((dev, comp))

    print(f"Sanitização {PADRAO_SAN} · passaporte {dados['id']}")
    print("\nPlano:")
    for dev, comp in alvos:
        det = comp["detalhes"]
        tipo = det.get("tipo_disco")
        passos = planejar_metodos(tipo, args.metodo)
        print(f"  · {dev}  {tipo}  {det.get('modelo')}  serial {det.get('serial') or 'não legível'}")
        print(f"    métodos, em ordem: {' → '.join(passos)}")
    if not args.executar:
        print("\nSIMULAÇÃO: nada foi apagado. Para apagar de verdade, repita o comando com --executar.")
        return

    esperado = "APAGAR " + " ".join(d for d, _ in alvos)
    print("\nATENÇÃO: os dados dos discos acima serão APAGADOS DE FORMA IRREVERSÍVEL.")
    if args.confirmacao is not None:
        digitado = args.confirmacao.strip()
    elif sys.stdin.isatty():
        digitado = input(f"Para confirmar, digite exatamente: {esperado}\n> ").strip()
    else:
        sys.exit(f'Confirmação necessária. Use --confirmacao "{esperado}".')
    if digitado != esperado:
        sys.exit("Confirmação incorreta. Nada foi apagado.")
    print("Iniciando em 3 s (Ctrl+C cancela)...")
    time.sleep(3)

    dados["sanitizacao"].update({"padrao": PADRAO_SAN, "validado": False, "observacao": AVISO_SAN})
    dados["sanitizacao"].setdefault("discos", [])
    pasta_cert = arq.parent / "certificados"
    for dev, comp in alvos:
        ultimo = [0.0]
        base = {"dispositivo": dev, "componente": comp["id"], "resultado": "em_andamento", "progresso": 0,
                "tipo_disco": comp["detalhes"].get("tipo_disco"), "modelo": comp["detalhes"].get("modelo"),
                "serial": comp["detalhes"].get("serial"), "padrao": PADRAO_SAN, "categoria": None,
                "metodo_rotulo": "preparando"}

        def publicar(reg):
            dados["sanitizacao"]["discos"] = [r for r in dados["sanitizacao"]["discos"] if r.get("componente") != comp["id"]] + [reg]
            dados["sanitizacao"]["status"] = agregar_status_sanitizacao(dados)
            p.salvar()

        publicar(dict(base))

        def cb(escrito, total, base=base, publicar=publicar, ultimo=ultimo):
            pct = int(escrito * 100 / total)
            print(f"\r  {dev}: {pct}%", end="", flush=True)
            if time.time() - ultimo[0] > 2:
                ultimo[0] = time.time()
                publicar(dict(base, progresso=pct, metodo_rotulo="Sobrescrita (1 passagem de zeros)", categoria="Clear"))

        print(f"\n  {dev}: lendo amostras, apagando e verificando...")
        reg = sanitizar_disco(comp, dev, args.metodo, args.operador, args.verificar_tudo, cb)
        print()
        comp["detalhes"]["sanitizado"] = reg["resultado"] == "concluida"
        comp["detalhes"]["sanitizacao"] = reg["resultado"]
        publicar(reg)
        cert = escrever_certificado(pasta_cert, dados["id"], reg)
        print(f"  {dev}: {reg['resultado'].upper()} · {reg.get('metodo_rotulo') or 'sem método'} · certificado em {cert}")
        print(f"    {reg['observacao']}")

    calcular_vereditos(dados, cfg)
    dados["sanitizacao"]["status"] = agregar_status_sanitizacao(dados)
    p.salvar()
    print(f"\nStatus da sanitização no passaporte: {dados['sanitizacao']['status']}")


# --------------------------------------------------------------------------
# Comando: scan
# --------------------------------------------------------------------------
def preparar_pasta(pasta):
    """Cria a pasta dos passaportes e confere se dá para gravar nela. Se o Windows bloquear (ex.: Acesso
    controlado a pastas em Documentos, que aparece como WinError 2), usa ~/triagem-dados e avisa."""
    pasta = Path(pasta)
    try:
        pasta.mkdir(parents=True, exist_ok=True)
        teste = pasta / ".teste-escrita"
        teste.write_text("ok", encoding="utf-8")
        teste.unlink()
        return pasta
    except OSError as e:
        alt = Path.home() / "triagem-dados"
        if alt.resolve() == pasta.resolve():
            raise
        print(f"[aviso] não consegui gravar em {pasta} ({e.strerror or e}). No Windows, isso costuma ser o "
              f"\"Acesso controlado a pastas\" do Defender bloqueando o Python em Documentos. Usando {alt}.",
              file=sys.stderr)
        alt.mkdir(parents=True, exist_ok=True)
        return alt


def relogio(t0):
    seg = time.monotonic() - t0
    return f"{int(seg // 60):02d}:{seg % 60:04.1f}"


def barra(frac, largura=20):
    frac = max(0.0, min(1.0, frac))
    cheio = int(largura * frac)
    return "[" + "#" * cheio + "-" * (largura - cheio) + f"] {int(frac * 100):3d}%"


def status_temporario(msg):
    """Linha de andamento sobrescrita pela próxima (só em terminal; em arquivo/pipe não polui a saída)."""
    if sys.stdout.isatty():
        print(msg.ljust(60), end="\r", flush=True)


def cmd_scan(args):
    t0 = time.monotonic()
    cfg = carregar_precos(args.precos)
    saida = preparar_pasta(args.saida)
    srv = None
    if args.painel:
        srv, url = iniciar_painel(saida, args.porta, aberto=False)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"Painel em {url} (abrindo no navegador)")
        webbrowser.open(url)
    p = Passaporte(saida, args.enviar, cfg, args.rotulo)
    dados = p.dados

    print(f"Triagem {VERSAO} · passaporte {dados['id']}")
    if WINDOWS:
        dados["avisos"].append("Diagnóstico pelo Windows da própria máquina (sem pendrive): a saúde dos discos se limita ao que o Windows expõe.")
    if not eh_root():
        if WINDOWS:
            aviso = "Sem administrador: horas de uso e desgaste dos discos e capacidade da bateria ficam de fora. Rode o PowerShell como administrador para a leitura completa."
        else:
            aviso = "Sem privilégios de root: dmidecode, smartctl e memtester podem não funcionar. Rode com sudo para a leitura completa."
        dados["avisos"].append(aviso)
        print("[aviso] " + aviso)
    p.salvar("inventario", 5)

    # 1. Inventário
    print(f"\n[1/3] Inventário · {relogio(t0)}")
    if WINDOWS:
        status_temporario("  lendo o hardware pelo Windows (alguns segundos)…")
    dados["sistema"] = inv_sistema()
    if dados["sistema"]["virtual"]:
        dados["avisos"].append(f"Ambiente virtual ({dados['sistema']['tipo_virtualizacao']}): os dados não representam hardware físico.")
    itens = inv_cpu() + inv_ram()
    discos, ignorados = inv_discos(args.incluir_usb)
    itens += discos + inv_gpu() + inv_placa() + inv_bateria()
    dados["ignorados"] = ignorados
    for i, (tipo, desc, det) in enumerate(itens, 1):
        dados["componentes"].append({
            "id": f"c{i}", "tipo": tipo, "descricao": desc, "detalhes": det,
            "saude": saude("nao_testado", None, []), "veredito": None,
        })
        print(f"  · {tipo:<10} {desc}".ljust(60))
    for msg in ignorados:
        print(f"  ! {msg}")
    p.salvar("saude", 20)

    # 2. Saúde
    print(f"\n[2/3] Saúde · {relogio(t0)}")
    gpus_nvidia = []
    if tem("nvidia-smi"):
        _, out, _ = sh(["nvidia-smi", "--query-gpu=name,memory.total,temperature.gpu,ecc.errors.uncorrected.aggregate.total",
                        "--format=csv,noheader,nounits"])
        gpus_nvidia = [[x.strip() for x in l.split(",")] for l in out.splitlines() if l.strip()]
    redfish_cfg = None
    if args.redfish:
        redfish_cfg = {"url": args.redfish, "usuario": args.redfish_usuario,
                       "senha": os.environ.get(args.redfish_senha_env), "inseguro": args.redfish_inseguro}
    n = len(dados["componentes"])
    for i, c in enumerate(dados["componentes"], 1):
        t = c["tipo"]
        status_temporario(f"  {barra((i - 1) / n)}  {relogio(t0)}  testando {t}…")
        if t == "CPU":
            testar_cpu(c, cfg, args.cpu_teste)
        elif t == "RAM":
            testar_ram(c, cfg, args.memtest)
        elif t == "Disco":
            testar_disco(c, cfg)
        elif t == "GPU":
            testar_gpu(c, cfg, gpus_nvidia)
        elif t == "Placa-mãe":
            testar_placa(c, cfg, redfish_cfg)
        elif t == "Bateria":
            testar_bateria(c, cfg)
        s = c["saude"]
        nota = "" if s["nota"] is None else f" · nota {s['nota']}"
        print(f"  · {t:<10} {s['status']}{nota}".ljust(60) + f"{relogio(t0)}")
        p.salvar("saude", 20 + 65 * i / n)

    # 3. Veredito
    print(f"\n[3/3] Veredito · {relogio(t0)}")
    p.salvar("veredito", 90)
    calcular_vereditos(dados, cfg)
    for c in dados["componentes"]:
        v = c["veredito"]
        valor = "—" if v["valor_estimado_brl"] is None else f"R$ {v['valor_estimado_brl']:.2f}"
        print(f"  · {c['tipo']:<10} {v['destino']:<9} {valor:>12}  {v['motivo']}")
    dados["duracao_scan_s"] = round(time.monotonic() - t0, 1)
    caminho = p.salvar("concluido", 100)
    t = dados["totais"]
    print(f"\nMáquina: {dados['destino_maquina']['destino']} ({dados['destino_maquina']['motivo']})")
    print(f"Valor recuperável (referência; ver precos.json): R$ {t['valor_recuperavel_brl']:.2f} · material: R$ {t['valor_material_brl']:.2f}")
    if t.get("co2_evitado_kg"):
        c2 = t["co2_evitado_kg"]
        print(f"CO2 evitado (faixa, RAM e discos): {c2['min']:.1f} a {c2['max']:.1f} kg")
    if WINDOWS:
        print("Sanitização NIST SP 800-88: não executada (só roda no Linux pelo pendrive).")
    else:
        print("Sanitização NIST SP 800-88: ainda NÃO executada. Para apagar os discos (com confirmação), use o comando sanitizar:")
        print(f"  sudo python3 triagem.py sanitizar --passaporte {caminho} --disco /dev/sdX   (sem --executar só simula)")
    print(f"Passaporte salvo em {caminho}")
    print(f"Tempo total do scan: {relogio(t0)}")
    if srv:
        print(f"\nPainel aberto em {url}. Ctrl+C para encerrar.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            srv.shutdown()
            print("\nEncerrado.")


# --------------------------------------------------------------------------
# Comando: painel
# --------------------------------------------------------------------------
def ip_local():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


class ServidorPainel(ThreadingHTTPServer):
    # No Windows, SO_REUSEADDR deixa dois servidores na mesma porta; sem ele, porta ocupada dá erro.
    allow_reuse_address = not WINDOWS


def html_do_painel():
    """Versão final do painel, se existir; senão o painel.html original."""
    for nome in ("HTML - Sankathon FINAL.html", "painel.html"):
        if (AQUI / nome).exists():
            return AQUI / nome
    sys.exit(f"painel não encontrado em {AQUI}")


def iniciar_painel(pasta, porta, aberto):
    """Cria o servidor do painel (sem iniciar o loop). Tenta as 10 portas seguintes se a pedida estiver ocupada."""
    pasta = Path(pasta)
    pasta.mkdir(parents=True, exist_ok=True)
    html = html_do_painel()

    class Handler(BaseHTTPRequestHandler):
        def _resp(self, codigo, corpo, tipo="application/json; charset=utf-8"):
            self.send_response(codigo)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(corpo)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(corpo)

        def do_GET(self):  # noqa: N802
            if self.path in ("/", "/index.html", "/painel.html"):
                self._resp(200, html.read_bytes(), "text/html; charset=utf-8")
            elif self.path.startswith("/api/maquinas"):
                lista = []
                for f in sorted(pasta.glob("*.json")):
                    try:
                        lista.append(json.loads(f.read_text(encoding="utf-8")))
                    except (OSError, ValueError):
                        continue
                lista.sort(key=lambda m: m.get("iniciado_em", ""))
                self._resp(200, json.dumps(lista, ensure_ascii=False).encode("utf-8"))
            else:
                self._resp(404, b'{"erro":"nao encontrado"}')

        def do_POST(self):  # noqa: N802
            if self.path != "/api/maquina":
                return self._resp(404, b'{"erro":"nao encontrado"}')
            tam = int(self.headers.get("Content-Length") or 0)
            if tam <= 0 or tam > 2_000_000:
                return self._resp(413, b'{"erro":"tamanho invalido"}')
            try:
                dados = json.loads(self.rfile.read(tam))
                mid = re.sub(r"[^A-Za-z0-9_.-]", "_", str(dados.get("id", "")))[:80]
                if not mid or not isinstance(dados, dict):
                    raise ValueError("sem id")
            except ValueError:
                return self._resp(400, b'{"erro":"json invalido"}')
            (pasta / f"{mid}.json").write_text(json.dumps(dados, ensure_ascii=False), encoding="utf-8")
            self._resp(200, b'{"ok":true}')

        def log_message(self, *a):  # silencioso
            pass

    host = "0.0.0.0" if aberto else "127.0.0.1"
    for p in range(porta, porta + 11):
        try:
            return ServidorPainel((host, p), Handler), f"http://127.0.0.1:{p}"
        except OSError:
            continue
    sys.exit(f"Portas {porta} a {porta + 10} ocupadas: use --porta com outro número.")


def cmd_painel(args):
    pasta = preparar_pasta(args.pasta)
    srv, url = iniciar_painel(pasta, args.porta, args.aberto)
    porta = srv.server_address[1]
    print(f"Painel em {url}  (dados em {pasta.resolve()})")
    if args.aberto:
        print(f"Aceitando conexões da rede. Na máquina descartada use: --enviar http://{ip_local()}:{porta}")
        print("Atenção: qualquer dispositivo da rede pode enviar dados ao painel. Use só em rede de confiança.")
    else:
        print("Somente esta máquina acessa o painel. Para receber de outra máquina, use --aberto.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nEncerrado.")


FERRAMENTAS = [
    ("lsblk", "util-linux", "lista os discos (necessária)"),
    ("dmidecode", "dmidecode", "módulos de RAM"),
    ("smartctl", "smartmontools", "saúde dos discos (SMART)"),
    ("memtester", "memtester", "teste rigoroso de RAM"),
    ("stress-ng", "stress-ng", "teste de estresse de CPU"),
    ("lspci", "pciutils", "GPUs"),
    ("nvidia-smi", None, "teste de GPU NVIDIA (vem com o driver NVIDIA)"),
    ("ipmitool", "ipmitool", "sensores da placa de servidor"),
    ("hdparm", "hdparm", "ATA Secure Erase (sanitização de SATA)"),
    ("nvme", "nvme-cli", "NVMe Format (sanitização de NVMe)"),
    ("blockdev", "util-linux", "limpar cache na verificação da sanitização"),
    ("findmnt", "util-linux", "proteção do disco do sistema na sanitização"),
]


def cmd_verificar_windows():
    print(f"Triagem {VERSAO} · verificação do ambiente (Windows)")
    print(f"Python {platform.python_version()} · Windows {platform.release()} · "
          f"{'administrador' if eh_root() else 'SEM administrador (abra o PowerShell como administrador)'}")
    print(f"  [{'ok' if tem('powershell') else 'falta'}] powershell  inventário e saúde dos discos (CIM/WMI)")
    print(f"  [{'ok' if tem('nvidia-smi') else 'falta'}] nvidia-smi  teste de GPU NVIDIA (vem com o driver; opcional)")
    print("\nArquivos:")
    for nome in (html_do_painel().name, "precos.json"):
        print(f"  [{'ok' if (AQUI / nome).exists() else 'falta'}] {nome}")
    print("\nPronto para: python triagem.py scan --painel")


def cmd_verificar(args):
    if WINDOWS:
        return cmd_verificar_windows()
    print(f"Triagem {VERSAO} · verificação do ambiente")
    print(f"Python {platform.python_version()} · {platform.system()} {platform.release()} · {'root' if eh_root() else 'SEM root (use sudo)'}")
    faltam = []
    print("\nFerramentas:")
    for cmd, pacote, para in FERRAMENTAS:
        ok = tem(cmd)
        print(f"  [{'ok' if ok else 'falta'}] {cmd:<11} {para}")
        if not ok and pacote:
            faltam.append(pacote)
    print("\nArquivos:")
    for nome in ("painel.html", "precos.json"):
        print(f"  [{'ok' if (AQUI / nome).exists() else 'falta'}] {nome}")
    if faltam:
        print("\nPara instalar o que falta (Debian/Ubuntu): sudo apt-get install -y " + " ".join(sorted(set(faltam))))
    else:
        print("\nTudo o que o script usa está instalado.")
    if not tem("smartctl") or not tem("dmidecode"):
        print("Aviso: sem smartctl/dmidecode o passaporte fica com RAM e discos 'não testados' e a máquina 'pendente de testes'.")


def main():
    if WINDOWS:  # console ou arquivo em cp1252 não derruba o script por causa de um caractere
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(errors="replace")
            except (AttributeError, ValueError):
                pass
    ap = argparse.ArgumentParser(description="Triagem (protótipo): diagnóstico e passaporte de hardware descartado")
    sub = ap.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("verificar", help="confere se as ferramentas e arquivos necessários estão disponíveis")
    v.set_defaults(func=cmd_verificar)

    s = sub.add_parser("scan", help="diagnostica esta máquina e gera o passaporte")
    s.add_argument("--saida", default=str(AQUI / "dados"), help="pasta dos passaportes JSON (padrão: ./dados)")
    s.add_argument("--enviar", metavar="URL", help="URL do painel, ex.: http://192.168.0.10:8000")
    s.add_argument("--memtest", type=int, default=128, metavar="MB", help="MB de RAM para o memtester (0 desativa; padrão 128)")
    s.add_argument("--incluir-usb", action="store_true", help="inclui discos USB (por padrão são ignorados)")
    s.add_argument("--precos", help="arquivo de premissas (padrão: precos.json ao lado do script)")
    s.add_argument("--rotulo", help="etiqueta do ativo ou patrimônio, ex.: LOTE01-007")
    s.add_argument("--redfish", metavar="URL", help="URL da BMC (Redfish), ex.: https://10.0.0.5 (somente leitura)")
    s.add_argument("--redfish-usuario", metavar="USUARIO", help="usuário da BMC")
    s.add_argument("--redfish-senha-env", default="REDFISH_SENHA", metavar="VAR", help="variável de ambiente com a senha da BMC (padrão REDFISH_SENHA)")
    s.add_argument("--redfish-inseguro", action="store_true", help="aceita certificado autoassinado da BMC")
    s.add_argument("--cpu-teste", type=int, default=10, metavar="SEG", help="segundos de teste de estresse da CPU (0 desativa; padrão 10)")
    s.add_argument("--painel", action="store_true", help="abre o painel no navegador desta máquina e acompanha o scan ao vivo")
    s.add_argument("--porta", type=int, default=8000, help="porta do painel com --painel (padrão 8000)")
    s.set_defaults(func=cmd_scan)

    sa = sub.add_parser("sanitizar", help="APAGA dados dos discos do passaporte (NIST SP 800-88). Padrão: só simula")
    sa.add_argument("--passaporte", required=True, help="passaporte JSON gerado pelo scan")
    sa.add_argument("--disco", action="append", required=True, metavar="DEV", help="disco a apagar, ex.: /dev/sdb (repita para vários)")
    sa.add_argument("--metodo", choices=["auto", "clear", "purge"], default="auto", help="auto: HDD=sobrescrita, SSD/NVMe=Purge com fallback para sobrescrita")
    sa.add_argument("--executar", action="store_true", help="apaga de verdade (sem isto, só simula)")
    sa.add_argument("--confirmacao", metavar="TEXTO", help='texto de confirmação, ex.: "APAGAR /dev/sdb" (senão será pedido)')
    sa.add_argument("--operador", help="nome de quem executa, registrado no certificado")
    sa.add_argument("--verificar-tudo", action="store_true", help="verifica o disco inteiro em vez de amostras (lento)")
    sa.add_argument("--teste-arquivo", action="store_true", help="aceita arquivo comum como alvo (somente testes)")
    sa.add_argument("--enviar", metavar="URL", help="URL do painel")
    sa.add_argument("--precos", help="arquivo de premissas")
    sa.set_defaults(func=cmd_sanitizar)

    pn = sub.add_parser("painel", help="serve o painel web e recebe passaportes")
    pn.add_argument("--pasta", default=str(AQUI / "dados"), help="pasta dos passaportes JSON (padrão: ./dados)")
    pn.add_argument("--porta", type=int, default=8000)
    pn.add_argument("--aberto", action="store_true", help="aceita conexões de outras máquinas da rede")
    pn.set_defaults(func=cmd_painel)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
