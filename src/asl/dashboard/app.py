import os
from pathlib import Path
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

from asl.config import get_config
from asl.approval.queue import ApprovalManager
from asl.approval.models import ApprovalStatus
from asl.safety.kill_switch import KillSwitch

router = APIRouter()
templates_dir = Path(__file__).parent / "templates"
static_dir = Path(__file__).parent / "static"

templates = Jinja2Templates(directory=str(templates_dir))

def get_managers():
    # In a real app, these might be injected via app.state, 
    # but for simplicity we instantiate/fetch them using config.
    config = get_config()
    db_path = getattr(config, 'db_path', os.path.join(os.getcwd(), 'data', 'asl.db'))
    ks_path = getattr(config, 'kill_switch_file', getattr(config, 'kill_switch_path', os.path.join(os.getcwd(), 'data', 'killswitch.db')))
    
    approval_manager = ApprovalManager(db_path=db_path)
    kill_switch = KillSwitch(db_path=ks_path)
    return approval_manager, kill_switch

@router.get("/", response_class=HTMLResponse)
async def dashboard_index(request: Request):
    approval_manager, kill_switch = get_managers()
    is_killed = kill_switch.is_active()
    return templates.TemplateResponse(request=request, name="index.html", context={
        "is_killed": is_killed
    })

@router.get("/queue", response_class=HTMLResponse)
async def get_queue(request: Request):
    approval_manager, _ = get_managers()
    pending = approval_manager.list_pending()
    return templates.TemplateResponse(request=request, name="_queue.html", context={
        "pending": pending
    })

@router.post("/kill", response_class=HTMLResponse)
async def activate_kill_switch(request: Request):
    _, kill_switch = get_managers()
    kill_switch.activate(reason="Dashboard Kill Button")
    return templates.TemplateResponse(request=request, name="_kill_status.html", context={
        "is_killed": True
    })

@router.post("/resume", response_class=HTMLResponse)
async def deactivate_kill_switch(request: Request):
    _, kill_switch = get_managers()
    kill_switch.deactivate(reason="Dashboard Resume Button")
    return templates.TemplateResponse(request=request, name="_kill_status.html", context={
        "is_killed": False
    })

@router.post("/approve/{req_id}", response_class=HTMLResponse)
async def approve_request(request: Request, req_id: str):
    approval_manager, _ = get_managers()
    approval_manager.approve(req_id, approver="dashboard_user")
    pending = approval_manager.list_pending()
    return templates.TemplateResponse(request=request, name="_queue.html", context={
        "pending": pending
    })

@router.post("/deny/{req_id}", response_class=HTMLResponse)
async def deny_request(request: Request, req_id: str):
    approval_manager, _ = get_managers()
    approval_manager.deny(req_id, approver="dashboard_user")
    pending = approval_manager.list_pending()
    return templates.TemplateResponse(request=request, name="_queue.html", context={
        "pending": pending
    })
