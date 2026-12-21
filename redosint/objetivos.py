# Archivo: objetivos.py
# Ruta: redosint/objetivos.py
"""Cola global de objetivos para la fase activa.

La llena `rdap` con la muestra ya puntuada. La consume `auditar`. Global y no
por corrida porque el trabajo activo es lento y conviene retomarlo.
"""

MAX_INTENTOS = 2
ESTADOS = ("pendiente", "hecho", "fallo", "error")


def encolar(c, ip, score):
    """Encola o actualiza el score sin duplicar ni revivir un estado final."""
    c.execute("""INSERT INTO objetivo(ip,score,estado,intentos,ts)
                 VALUES(?,?,'pendiente',0,datetime('now'))
                 ON CONFLICT(ip) DO UPDATE SET score=excluded.score""",
              (ip, int(score)))


def pendientes(c, tope):
    return [fila["ip"] for fila in c.execute(
        "SELECT ip FROM objetivo WHERE estado='pendiente' AND intentos<? "
        "ORDER BY score DESC, ts LIMIT ?", (MAX_INTENTOS, max(1, int(tope))))]


def marcar(c, ip, estado):
    if estado == "error":
        c.execute("UPDATE objetivo SET estado='error', ts=datetime('now') "
                  "WHERE ip=?", (ip,))
    elif estado == "fallo":
        c.execute("UPDATE objetivo SET intentos=intentos+1, "
                  "estado=CASE WHEN intentos+1>=? THEN 'fallo' "
                  "ELSE 'pendiente' END WHERE ip=?", (MAX_INTENTOS, ip))
    else:
        c.execute("UPDATE objetivo SET estado=?, ts=datetime('now') WHERE ip=?",
                  (estado, ip))
    c.commit()


def reintentar(c):
    """Devuelve los parkeados a la cola con intentos en cero."""
    cur = c.execute("UPDATE objetivo SET estado='pendiente', intentos=0 "
                    "WHERE estado='error'")
    c.commit()
    return cur.rowcount


def resumen(c):
    return {fila["estado"]: fila["n"] for fila in c.execute(
        "SELECT estado, COUNT(*) AS n FROM objetivo GROUP BY estado")}
