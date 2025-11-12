from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import tldextract
import os
import dns.resolver
import dns.exception
from dotenv import load_dotenv
from fastapi.middleware.cors import CORSMiddleware
from fastapi import Depends, Header

# Load environment variables from .env file
load_dotenv(dotenv_path="PSL/.env")

app = FastAPI()

# Configure CORS
origins = ["*"] # Allow all origins as requested

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static files (for index.html)
app.mount("/static", StaticFiles(directory="PSL/static"), name="static")

# Templates for serving HTML
templates = Jinja2Templates(directory="PSL")

# API Key authentication dependency
async def get_api_key(x_api_key: str = Header(...)):
    api_keys_str = os.getenv("API_KEYS")
    if not api_keys_str:
        raise HTTPException(status_code=500, detail="API_KEYS environment variable not set.")
    
    valid_api_keys = [key.strip() for key in api_keys_str.split(',')]
    if x_api_key not in valid_api_keys:
        raise HTTPException(status_code=401, detail="Invalid API Key")
    return x_api_key

@app.get("/", response_class=HTMLResponse)
async def read_root(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

@app.get("/api/resolve", dependencies=[Depends(get_api_key)])
async def resolve_domain(host: str):
    if not host:
        raise HTTPException(status_code=400, detail="Host parameter is required.")

@app.get("/proxy/resolve")
async def proxy_resolve_domain(host: str):
    # Get the API key from environment variables for internal use
    api_keys_str = os.getenv("API_KEYS")
    if not api_keys_str:
        raise HTTPException(status_code=500, detail="API_KEYS environment variable not set for proxy.")
    
    # Use the first API key for the internal call
    internal_api_key = api_keys_str.split(',')[0].strip()

    # Make an internal call to the protected /api/resolve endpoint
    # For simplicity, we'll simulate the call directly within the app.
    # In a real-world scenario, you might use httpx or requests to call a separate service.
    
    # Re-use the logic from resolve_domain directly
    try:
        extracted = tldextract.extract(host)
        if not extracted.domain:
            raise HTTPException(status_code=400, detail="Invalid hostname: No domain found.")
        if not extracted.suffix:
            raise HTTPException(status_code=400, detail="Invalid TLD: No public suffix found.")

        registrable_domain = f"{extracted.domain}.{extracted.suffix}"
        email_address = f"admin@{registrable_domain}"

        domain_exists = await check_domain_existence(registrable_domain)

        return JSONResponse(content={
            "input": host,
            "registrable": registrable_domain,
            "email": email_address,
            "exists": domain_exists
        })
    except HTTPException as http_exc:
        error_message = http_exc.detail
        exists_status = None
        if "Invalid TLD" in error_message:
            exists_status = "INVALID TLD"
        elif "Invalid hostname" in error_message:
            exists_status = "INVALID HOSTNAME"
        
        return JSONResponse(content={
            "input": host,
            "registrable": None,
            "email": None,
            "exists": exists_status
        }, status_code=http_exc.status_code)
async def check_domain_existence(domain: str) -> bool:
    """
    Checks if a domain exists by querying for NS records.
    """
    try:
        # Query for NS records to check if the domain resolves
        dns.resolver.resolve(domain, 'NS')
        return True
    except dns.resolver.NXDOMAIN:
        # Domain does not exist
        return False
    except dns.exception.DNSException:
        # Other DNS errors (e.g., SERVFAIL, Timeout, NoNameservers)
        # For simplicity, we'll treat these as "does not exist" for this task.
        return False

if __name__ == "__main__":
    import uvicorn
    # Ensure the static directory exists for index.html
    os.makedirs("PSL/static", exist_ok=True)
    uvicorn.run(app, host="0.0.0.0", port=8000)
