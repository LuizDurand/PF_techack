from fastapi import FastAPI, Query, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from typing import List
import uvicorn
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

from .phishing_detector import analyze_url, AnalysisResult
from .storage import HistoryDB
from .report import export_csv, export_json

app = FastAPI(title="PhishGuard API", version="1.0.0")

# Servindo arquivos estáticos
static_files = StaticFiles(directory="src/static")
app.mount("/static", static_files, name="static")
templates = Jinja2Templates(directory="src/templates")

# Configuração CORS para permitir requisições do frontend
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DB = HistoryDB("urls.db")

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

from urllib.parse import urlparse
import re

def validate_url(url: str) -> bool:
    try:
        result = urlparse(url)
        return all([result.scheme in ['http', 'https'], result.netloc])
    except:
        return False

@app.get("/analyze")
async def analyze(url: str = Query(..., min_length=4)):
    # Validação básica da URL
    if not validate_url(url):
        raise HTTPException(
            status_code=400,
            detail={
                "error": "URL inválida",
                "message": "A URL deve começar com http:// ou https:// e ter um domínio válido",
                "example": "https://exemplo.com"
            }
        )
    
    try:
        # Verifica se temos uma análise recente
        recent = DB.get_recent_analysis(url)
        if recent:
            # Se tiver análise recente, retorna ela
            return JSONResponse(recent)
            
        # Se não tiver análise recente, faz uma nova
        result: AnalysisResult = await analyze_url(url)
        DB.save(result)
        return JSONResponse(result.model_dump())
    except Exception as e:
        # Log do erro para debugging
        import traceback
        print(f"Erro ao analisar {url}:", str(e))
        print(traceback.format_exc())
        
        raise HTTPException(
            status_code=400,
            detail={
                "error": "Erro na análise",
                "message": str(e),
                "url": url
            }
        )

@app.post("/batch")
async def batch(urls: List[str]):
    results = []
    for u in urls:
        try:
            r = await analyze_url(u)
            DB.save(r)
            results.append(r.model_dump())
        except Exception as e:
            results.append({"url": u, "error": str(e)})
    return JSONResponse(results)

@app.get("/history")
async def history(limit: int = 100):
    data = DB.last(limit)
    return JSONResponse(
        content=data,
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Expires": "0"
        }
    )

@app.get("/export/csv")
async def export_as_csv():
    data = DB.last(10000)
    return export_csv(data)

@app.get("/export/json")
async def export_as_json():
    data = DB.last(10000)
    return export_json(data)

if __name__ == "__main__":
    uvicorn.run("src.main:app", host="0.0.0.0", port=8000, reload=True)
