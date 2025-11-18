from fastapi.responses import StreamingResponse, JSONResponse
import io, csv, json

def export_csv(rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    if rows:
        # rows are dicts with same keys
        keys = rows[0].keys()
        w.writerow(keys)
        for r in rows:
            w.writerow([r.get(k, "") for k in keys])
    buf.seek(0)
    return StreamingResponse(iter([buf.read()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=history.csv"})

def export_json(rows):
    return JSONResponse(rows)
