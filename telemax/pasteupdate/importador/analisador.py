import configparser
import json
import os
import zipfile
import xml.etree.ElementTree as ET
from io import BytesIO

MAX_FILE_SIZE = 2 * 1024 * 1024
MAX_ZIP_FILES = 30



def parse_text(text, ext):
    text = text.lstrip("\ufeff").strip()
    if not text:
        raise ValueError("Arquivo vazio.")

    # Primeiro tenta interpretar o conteúdo inteiro como JSON.
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return value
    except (ValueError, TypeError):
        pass

    # Alguns formatos de texto colocam um cabeçalho antes do JSON.
    # Procura o primeiro objeto JSON válido sem depender do nome do arquivo.
    decoder = json.JSONDecoder()
    for pos, char in enumerate(text):
        if char != "{":
            continue
        try:
            value, _ = decoder.raw_decode(text[pos:])
            if isinstance(value, dict):
                return value
        except (ValueError, TypeError):
            continue

    if ext == ".xml":
        root = ET.fromstring(text)

        def convert(node):
            children = list(node)
            if not children:
                return node.text or ""
            result = {}
            for child in children:
                value = convert(child)
                if child.tag in result:
                    if not isinstance(result[child.tag], list):
                        result[child.tag] = [result[child.tag]]
                    result[child.tag].append(value)
                else:
                    result[child.tag] = value
            return result

        return {root.tag: convert(root)}

    if ext == ".ini":
        parser = configparser.ConfigParser()
        parser.read_string(text)
        return {
            section: dict(parser.items(section))
            for section in parser.sections()
        }

    raise ValueError(
        "Não encontrei JSON válido nem estrutura XML/INI reconhecida."
    )

def parse_file(filename, content):
    if len(content) > MAX_FILE_SIZE:
        raise ValueError("Limite de 2 MB por arquivo.")

    ext = os.path.splitext(filename.lower())[1]

    if ext == ".zip":
        result = []
        with zipfile.ZipFile(BytesIO(content)) as archive:
            members = [
                item for item in archive.infolist()
                if not item.is_dir()
            ]
            if len(members) > MAX_ZIP_FILES:
                raise ValueError("ZIP contém arquivos demais.")

            total = 0
            for item in members:
                name = item.filename
                if (
                    name.startswith("/")
                    or ".." in name.split("/")
                    or item.file_size > MAX_FILE_SIZE
                ):
                    continue

                total += item.file_size
                if total > MAX_FILE_SIZE:
                    raise ValueError("Conteúdo total do ZIP excede 2 MB.")

                inner_ext = os.path.splitext(name.lower())[1]
                if inner_ext not in (
                    ".json", ".txt", ".xml", ".ini", ".ehi", ".npv"
                ):
                    continue

                result.append(
                    (name, parse_text(archive.read(item), inner_ext))
                )

        if not result:
            raise ValueError("Nenhum arquivo compatível encontrado no ZIP.")
        return result

    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("O conteúdo não é texto UTF-8 legível.")

    return [(filename, parse_text(text, ext))]


def compare_fields(current, imported, prefix=""):
    changes = []
    keys = list(current.keys())
    keys.extend(key for key in imported if key not in current)

    for key in keys:
        path = "{}.{}".format(prefix, key) if prefix else str(key)
        before = current.get(key)
        after = imported.get(key)

        if key in current and key in imported:
            if isinstance(before, dict) and isinstance(after, dict):
                changes.extend(compare_fields(before, after, path))
            elif before != after:
                changes.append({
                    "path": path,
                    "before": before,
                    "after": after,
                    "kind": "substituir"
                })
        elif key in imported:
            changes.append({
                "path": path,
                "before": None,
                "after": after,
                "kind": "adicionar"
            })

    return changes


def apply_selected_fields(current, imported, selected_paths):
    """Aplica caminhos selecionados em dicionários e listas."""
    result = json.loads(json.dumps(current, ensure_ascii=False))

    def get_value(obj, path):
        node = obj
        for part in path.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            else:
                return None, False
        return node, True

    def set_value(obj, path, value):
        parts = path.split(".")
        node = obj
        for part in parts[:-1]:
            if isinstance(node, dict) and part in node:
                node = node[part]
            elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            else:
                return False

        last = parts[-1]
        if isinstance(node, dict):
            node[last] = value
            return True
        if isinstance(node, list) and last.isdigit() and int(last) < len(node):
            node[int(last)] = value
            return True
        return False

    for path in selected_paths:
        value, exists = get_value(imported, path)
        if exists:
            set_value(result, path, value)

    return result

