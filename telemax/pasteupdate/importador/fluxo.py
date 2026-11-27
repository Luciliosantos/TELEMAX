import copy
import json

CAMPOS_PROTEGIDOS = {"version", "urlupdate"}

def comparar(atual, importado, caminho=""):
    mudancas = []
    if isinstance(atual, dict) and isinstance(importado, dict):
        chaves = list(atual)
        chaves.extend(k for k in importado if k not in atual)
        for chave in chaves:
            if str(chave).lower() in CAMPOS_PROTEGIDOS:
                continue
            path = f"{caminho}.{chave}" if caminho else str(chave)
            if chave not in importado:
                continue
            if chave not in atual:
                valor = importado[chave]
                if isinstance(valor, dict):
                    mudancas.extend(comparar({}, valor, path))
                elif isinstance(valor, list) and valor and all(isinstance(x, dict) for x in valor):
                    for i, item in enumerate(valor):
                        mudancas.extend(comparar({}, item, f"{path}.{i}"))
                else:
                    mudancas.append({"path": path, "before": None, "after": valor, "kind": "adicionar"})
            else:
                mudancas.extend(comparar(atual[chave], importado[chave], path))
        return mudancas

    if isinstance(atual, list) and isinstance(importado, list):
        comuns = min(len(atual), len(importado))
        for i in range(comuns):
            path = f"{caminho}.{i}" if caminho else str(i)
            mudancas.extend(comparar(atual[i], importado[i], path))
        for i in range(comuns, len(importado)):
            path = f"{caminho}.{i}" if caminho else str(i)
            item = importado[i]
            if isinstance(item, dict):
                mudancas.extend(comparar({}, item, path))
            elif isinstance(item, list) and item and all(isinstance(x, dict) for x in item):
                for j, nested in enumerate(item):
                    mudancas.extend(comparar({}, nested, f"{path}.{j}"))
            else:
                mudancas.append({"path": path, "before": None, "after": item, "kind": "adicionar item"})
        return mudancas

    if atual != importado:
        mudancas.append({"path": caminho, "before": atual, "after": importado, "kind": "substituir"})
    return mudancas

def obter(obj, caminho):
    atual = obj
    for parte in caminho.split(".") if caminho else []:
        if isinstance(atual, dict) and parte in atual:
            atual = atual[parte]
        elif isinstance(atual, list) and parte.isdigit():
            indice = int(parte)
            if indice >= len(atual):
                return None, False
            atual = atual[indice]
        else:
            return None, False
    return atual, True

def aplicar(atual, mudancas, selecionadas):
    resultado = copy.deepcopy(atual)

    def definir(obj, partes, valor):
        parte = partes[0]
        ultimo = len(partes) == 1
        proxima = partes[1] if not ultimo else None

        if isinstance(obj, dict):
            if ultimo:
                obj[parte] = copy.deepcopy(valor)
                return True
            if parte not in obj or not isinstance(obj[parte], (dict, list)):
                obj[parte] = [] if proxima.isdigit() else {}
            return definir(obj[parte], partes[1:], valor)

        if isinstance(obj, list) and parte.isdigit():
            indice = int(parte)
            while len(obj) <= indice:
                if ultimo:
                    obj.append(None)
                else:
                    obj.append([] if proxima.isdigit() else {})
            if ultimo:
                obj[indice] = copy.deepcopy(valor)
                return True
            if not isinstance(obj[indice], (dict, list)):
                obj[indice] = [] if proxima.isdigit() else {}
            return definir(obj[indice], partes[1:], valor)
        return False

    for indice in sorted(selecionadas):
        if isinstance(indice, int) and 0 <= indice < len(mudancas):
            path = mudancas[indice]["path"]
            if path:
                definir(resultado, path.split("."), mudancas[indice]["after"])
    return resultado

def validar_json(data):
    if not isinstance(data, dict):
        raise ValueError("O destino precisa ser um objeto JSON.")
    json.dumps(data, ensure_ascii=False, allow_nan=False)
    return data
