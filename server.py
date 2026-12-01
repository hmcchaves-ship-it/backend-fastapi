from fastapi import FastAPI, APIRouter, HTTPException, Depends, Header
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo.errors import DuplicateKeyError
from bson import ObjectId
from pydantic import BaseModel, Field, ConfigDict, BeforeValidator, EmailStr
from typing import Annotated, Optional, List
from datetime import datetime, timezone, timedelta, date as date_cls
from zoneinfo import ZoneInfo
from pathlib import Path
import os
import uuid
import logging
import bcrypt
import jwt

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

client = AsyncIOMotorClient(os.environ["MONGO_URL"])
db = client[os.environ["DB_NAME"]]
JWT_SECRET = os.environ["JWT_SECRET"]
ADMIN_EMAIL = os.environ["ADMIN_EMAIL"].lower().strip()
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]
TZ = ZoneInfo("Europe/Lisbon")
JWT_DAYS = 30

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI()
api = APIRouter(prefix="/api")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8081",
        "http://127.0.0.1:8081",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
# ---------------------------------------------------------------- models
PyObjectId = Annotated[str, BeforeValidator(str)]


class BaseDocument(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    id: Optional[PyObjectId] = Field(default=None, alias="_id")

    @classmethod
    def from_mongo(cls, doc):
        return cls.model_validate(doc) if doc else None

    def to_mongo(self) -> dict:
        d = self.model_dump(by_alias=True)
        if d.get("_id") is None:
            d.pop("_id", None)
        else:
            d["_id"] = ObjectId(d["_id"])
        return d

    def out(self) -> dict:
        return self.model_dump()


class Membership(BaseModel):
    start: Optional[str] = None
    end: Optional[str] = None
    value: Optional[float] = None
    payment_status: str = "Pendente"  # Pago | Pendente


class User(BaseDocument):
    email: str
    name: str
    role: str  # admin | student
    phone: Optional[str] = ""
    start_date: Optional[str] = None
    password_hash: str = ""
    membership: Optional[Membership] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def public(self) -> dict:
        d = self.model_dump(exclude={"password_hash"})
        return d


class Booking(BaseDocument):
    student_id: str
    date: str
    time: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class Block(BaseDocument):
    date: str
    time: str


class Exercise(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    sets: Optional[int] = None
    reps: Optional[str] = None
    load: Optional[float] = None
    rest: Optional[int] = None  # seconds
    notes: Optional[str] = ""


class Workout(BaseDocument):
    student_id: str
    name: str
    exercises: List[Exercise] = []
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class LoadLog(BaseDocument):
    student_id: str
    workout_id: Optional[str] = None
    exercise_id: Optional[str] = None
    exercise_name: str
    load: float
    reps: Optional[str] = None
    date: str


class WeightLog(BaseDocument):
    student_id: str
    weight: float
    date: str


class Notification(BaseDocument):
    user_id: str
    type: str
    title: str
    message: str
    read: bool = False
    key: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# request bodies
class LoginIn(BaseModel):
    email: str
    password: str


class StudentIn(BaseModel):
    name: str
    email: EmailStr
    phone: Optional[str] = ""
    start_date: Optional[str] = None
    password: Optional[str] = None


class BookingIn(BaseModel):
    date: str
    time: str
    student_id: Optional[str] = None


class BookingUpdate(BaseModel):
    date: str
    time: str
    student_id: Optional[str] = None


class SlotIn(BaseModel):
    date: str
    time: str


class WorkoutIn(BaseModel):
    student_id: str
    name: str
    exercises: List[Exercise] = []


class LoadIn(BaseModel):
    student_id: Optional[str] = None
    workout_id: Optional[str] = None
    exercise_id: Optional[str] = None
    exercise_name: str
    load: float
    reps: Optional[str] = None
    date: Optional[str] = None


class WeightIn(BaseModel):
    student_id: str
    weight: float
    date: str


class WeightUpdate(BaseModel):
    weight: float
    date: str


class SettingsIn(BaseModel):
    notice_days: int


# ---------------------------------------------------------------- helpers
DAY_NAMES = ["segunda-feira", "terça-feira", "quarta-feira", "quinta-feira", "sexta-feira", "sábado", "domingo"]


def now_local() -> datetime:
    return datetime.now(TZ)


def today_str() -> str:
    return now_local().date().isoformat()


def parse_date(s: str) -> date_cls:
    try:
        return date_cls.fromisoformat(s)
    except Exception:
        raise HTTPException(400, "Data inválida.")


def fmt_date(s: Optional[str]) -> str:
    if not s:
        return ""
    d = date_cls.fromisoformat(s)
    return d.strftime("%d/%m/%Y")


def schedule_for(d: date_cls) -> List[str]:
    wd = d.weekday()
    if wd <= 4:
        return [f"{h:02d}:00" for h in range(7, 22)]  # 07:00 – 22:00
    if wd == 5:
        return [f"{h:02d}:00" for h in range(9, 13)]  # 09:00 – 13:00
    return []


def is_past(date_s: str, time_s: str) -> bool:
    dt = datetime.fromisoformat(f"{date_s}T{time_s}").replace(tzinfo=TZ)
    return dt <= now_local()


def hash_pw(p: str) -> str:
    return bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()


def verify_pw(p: str, h: str) -> bool:
    try:
        return bcrypt.checkpw(p.encode(), h.encode())
    except Exception:
        return False


def make_token(user: User) -> str:
    exp = datetime.now(timezone.utc) + timedelta(days=JWT_DAYS)
    return jwt.encode({"sub": user.id, "role": user.role, "exp": exp}, JWT_SECRET, algorithm="HS256")


async def current_user(authorization: Optional[str] = Header(None)) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Sessão inválida. Inicie sessão novamente.")
    try:
        payload = jwt.decode(authorization.split(" ", 1)[1], JWT_SECRET, algorithms=["HS256"])
        uid = payload.get("sub")
        if not uid or not ObjectId.is_valid(uid):
            raise ValueError()
    except Exception:
        raise HTTPException(401, "Sessão inválida. Inicie sessão novamente.")
    user = User.from_mongo(await db.users.find_one({"_id": ObjectId(uid)}))
    if not user:
        raise HTTPException(401, "Sessão inválida. Inicie sessão novamente.")
    return user


async def admin_only(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Sem permissão.")
    return user


def scope_student(user: User, student_id: Optional[str]) -> str:
    """Students can only access their own data; admin must provide a student id."""
    if user.role == "student":
        return user.id
    if not student_id:
        raise HTTPException(400, "Aluno em falta.")
    return student_id


async def get_student(student_id: str) -> User:
    if not ObjectId.is_valid(student_id):
        raise HTTPException(404, "Aluno não encontrado.")
    s = User.from_mongo(await db.users.find_one({"_id": ObjectId(student_id), "role": "student"}))
    if not s:
        raise HTTPException(404, "Aluno não encontrado.")
    return s


async def get_settings() -> dict:
    s = await db.settings.find_one({"key": "global"}, {"_id": 0})
    return {"notice_days": (s or {}).get("notice_days", 5)}


def membership_info(m: Optional[Membership], notice_days: int) -> dict:
    if not m or not m.end:
        return {"status": "Sem mensalidade", "days_left": None, "ending_soon": False,
                "start": None, "end": None, "value": None, "payment_status": None}
    days_left = (date_cls.fromisoformat(m.end) - now_local().date()).days
    if days_left < 0:
        status = "Expirada"
    elif days_left <= notice_days:
        status = "A terminar"
    else:
        status = "Ativa"
    return {"status": status, "days_left": days_left, "ending_soon": 0 <= days_left <= notice_days,
            "start": m.start, "end": m.end, "value": m.value, "payment_status": m.payment_status}


async def notify(user_id: str, type_: str, title: str, message: str, key: Optional[str] = None):
    n = Notification(user_id=user_id, type=type_, title=title, message=message, key=key)
    if key and await db.notifications.find_one({"user_id": user_id, "key": key}):
        return
    await db.notifications.insert_one(n.to_mongo())


async def check_membership_notice(student: User, notice_days: int):
    info = membership_info(student.membership, notice_days)
    if info["ending_soon"]:
        await notify(student.id, "mensalidade", "A sua mensalidade está a terminar",
                     f"A sua mensalidade termina no dia {fmt_date(info['end'])}.",
                     key=f"membership:{info['end']}")


async def admin_ids() -> List[str]:
    return [str(d["_id"]) async for d in db.users.find({"role": "admin"}, {"_id": 1})]


def booking_label(date_s: str, time_s: str) -> str:
    d = date_cls.fromisoformat(date_s)
    return f"{DAY_NAMES[d.weekday()]}, {d.strftime('%d/%m')} às {time_s}"


async def next_booking(student_id: str) -> Optional[dict]:
    today = today_str()
    async for b in db.bookings.find({"student_id": student_id, "date": {"$gte": today}}).sort([("date", 1), ("time", 1)]):
        bk = Booking.from_mongo(b)
        if not is_past(bk.date, bk.time):
            return bk.out()
    return None


async def names_map() -> dict:
    return {str(u["_id"]): u["name"] async for u in db.users.find({"role": "student"}, {"name": 1})}


async def validate_slot(date_s: str, time_s: str, ignore_booking: Optional[str] = None):
    d = parse_date(date_s)
    if time_s not in schedule_for(d):
        raise HTTPException(400, "Horário fora do horário do estúdio.")
    if is_past(date_s, time_s):
        raise HTTPException(400, "Não é possível marcar aulas no passado.")
    if await db.blocks.find_one({"date": date_s, "time": time_s}):
        raise HTTPException(409, "Este horário está bloqueado.")
    existing = await db.bookings.find_one({"date": date_s, "time": time_s})
    if existing and str(existing["_id"]) != ignore_booking:
        raise HTTPException(409, "Este horário já está ocupado.")


async def log_load_changes(student_id: str, workout: Workout, previous: Optional[Workout]):
    prev = {e.id: e.load for e in (previous.exercises if previous else [])}
    today = today_str()
    for e in workout.exercises:
        if e.load is not None and prev.get(e.id) != e.load:
            await db.load_logs.update_one(
                {"student_id": student_id, "exercise_name": e.name.strip(), "date": today},
                {"$set": LoadLog(student_id=student_id, workout_id=workout.id, exercise_id=e.id,
                                 exercise_name=e.name.strip(), load=e.load, reps=e.reps, date=today).to_mongo()},
                upsert=True)


# ---------------------------------------------------------------- auth
@api.get("/")
async def root():
    return {"message": "Estúdio Miguel Machado API"}


@api.post("/auth/login")
async def login(body: LoginIn):
    user = User.from_mongo(await db.users.find_one({"email": body.email.lower().strip()}))
    if not user or not verify_pw(body.password, user.password_hash):
        raise HTTPException(401, "Email ou palavra-passe incorretos.")
    return {"token": make_token(user), "user": user.public()}


@api.get("/auth/me")
async def me(user: User = Depends(current_user)):
    return user.public()


# ---------------------------------------------------------------- home
@api.get("/home/student")
async def home_student(user: User = Depends(current_user)):
    sid = scope_student(user, None) if user.role == "student" else None
    if not sid:
        raise HTTPException(403, "Sem permissão.")
    settings = await get_settings()
    await check_membership_notice(user, settings["notice_days"])
    w = await db.workouts.find_one({"student_id": sid}, sort=[("name", 1)])
    weights = [WeightLog.from_mongo(x).out() async for x in db.weights.find({"student_id": sid}).sort("date", -1).limit(2)]
    unread = await db.notifications.count_documents({"user_id": sid, "read": False})
    return {
        "user": user.public(),
        "next_booking": await next_booking(sid),
        "workout": Workout.from_mongo(w).out() if w else None,
        "weights": weights,
        "membership": membership_info(user.membership, settings["notice_days"]),
        "unread": unread,
    }


@api.get("/home/admin")
async def home_admin(user: User = Depends(admin_only)):
    settings = await get_settings()
    names = await names_map()
    today = today_str()
    todays = [Booking.from_mongo(b).out() async for b in db.bookings.find({"date": today}).sort("time", 1)]
    for b in todays:
        b["student_name"] = names.get(b["student_id"], "Aluno")
    expiring = []
    async for s in db.users.find({"role": "student"}):
        st = User.from_mongo(s)
        await check_membership_notice(st, settings["notice_days"])
        info = membership_info(st.membership, settings["notice_days"])
        if info["ending_soon"] or info["status"] == "Expirada":
            expiring.append({"student_id": st.id, "name": st.name, **info})
    expiring.sort(key=lambda x: x["days_left"])
    unread = await db.notifications.count_documents({"user_id": user.id, "read": False})
    return {"user": user.public(), "today": todays, "expiring": expiring, "unread": unread,
            "notice_days": settings["notice_days"]}


# ---------------------------------------------------------------- slots & bookings
@api.get("/slots")
async def slots(date: str, user: User = Depends(current_user)):
    d = parse_date(date)
    names = await names_map() if user.role == "admin" else {}
    bookings = {b["time"]: Booking.from_mongo(b) async for b in db.bookings.find({"date": date})}
    blocks = {b["time"] async for b in db.blocks.find({"date": date})}
    out = []
    for t in schedule_for(d):
        past = is_past(date, t)
        b = bookings.get(t)
        item = {"time": t, "past": past}
        if b:
            if user.role == "admin":
                item.update(status="booked", booking={**b.out(), "student_name": names.get(b.student_id, "Aluno")})
            elif b.student_id == user.id:
                item.update(status="mine", booking=b.out())
            else:
                item.update(status="booked")
        elif t in blocks:
            item.update(status="blocked")
        else:
            item.update(status="available")
        out.append(item)
    return {"date": date, "slots": out}


@api.get("/bookings")
async def list_bookings(start: str, end: str, user: User = Depends(current_user)):
    q = {"date": {"$gte": start, "$lte": end}}
    if user.role == "student":
        q["student_id"] = user.id
    names = await names_map() if user.role == "admin" else {}
    res = []
    async for b in db.bookings.find(q).sort([("date", 1), ("time", 1)]):
        o = Booking.from_mongo(b).out()
        if user.role == "admin":
            o["student_name"] = names.get(o["student_id"], "Aluno")
        res.append(o)
    blocks = [Block.from_mongo(b).out() async for b in db.blocks.find(q if user.role == "admin" else {"_id": None})]
    return {"bookings": res, "blocks": blocks}


@api.post("/bookings")
async def create_booking(body: BookingIn, user: User = Depends(current_user)):
    sid = scope_student(user, body.student_id)
    student = await get_student(sid)
    await validate_slot(body.date, body.time)
    bk = Booking(student_id=sid, date=body.date, time=body.time)
    try:
        res = await db.bookings.insert_one(bk.to_mongo())
    except DuplicateKeyError:
        raise HTTPException(409, "Este horário já está ocupado.")
    bk.id = str(res.inserted_id)
    label = booking_label(body.date, body.time)
    await notify(sid, "aula_marcada", "Aula marcada", f"A sua aula individual está marcada para {label}.")
    if user.role == "student":
        for aid in await admin_ids():
            await notify(aid, "aula_marcada", "Nova marcação", f"{student.name} marcou aula para {label}.")
    return bk.out()


@api.put("/bookings/{booking_id}")
async def update_booking(booking_id: str, body: BookingUpdate, user: User = Depends(admin_only)):
    if not ObjectId.is_valid(booking_id):
        raise HTTPException(404, "Marcação não encontrada.")
    old = Booking.from_mongo(await db.bookings.find_one({"_id": ObjectId(booking_id)}))
    if not old:
        raise HTTPException(404, "Marcação não encontrada.")
    sid = body.student_id or old.student_id
    await get_student(sid)
    await validate_slot(body.date, body.time, ignore_booking=booking_id)
    try:
        await db.bookings.update_one({"_id": ObjectId(booking_id)},
                                     {"$set": {"date": body.date, "time": body.time, "student_id": sid}})
    except DuplicateKeyError:
        raise HTTPException(409, "Este horário já está ocupado.")
    if sid != old.student_id:
        await notify(old.student_id, "aula_cancelada", "Aula cancelada",
                     f"A sua aula de {booking_label(old.date, old.time)} foi cancelada.")
        await notify(sid, "aula_marcada", "Aula marcada",
                     f"A sua aula individual está marcada para {booking_label(body.date, body.time)}.")
    else:
        await notify(sid, "aula_alterada", "Aula alterada",
                     f"A sua aula foi alterada para {booking_label(body.date, body.time)}.")
    return Booking.from_mongo(await db.bookings.find_one({"_id": ObjectId(booking_id)})).out()


@api.delete("/bookings/{booking_id}")
async def delete_booking(booking_id: str, user: User = Depends(current_user)):
    if not ObjectId.is_valid(booking_id):
        raise HTTPException(404, "Marcação não encontrada.")
    bk = Booking.from_mongo(await db.bookings.find_one({"_id": ObjectId(booking_id)}))
    if not bk or (user.role == "student" and bk.student_id != user.id):
        raise HTTPException(404, "Marcação não encontrada.")
    await db.bookings.delete_one({"_id": ObjectId(booking_id)})
    label = booking_label(bk.date, bk.time)
    if user.role == "admin":
        await notify(bk.student_id, "aula_cancelada", "Aula cancelada", f"A sua aula de {label} foi cancelada.")
    else:
        for aid in await admin_ids():
            await notify(aid, "aula_cancelada", "Aula cancelada", f"{user.name} cancelou a aula de {label}.")
    return {"ok": True}


@api.post("/blocks")
async def block_slot(body: SlotIn, user: User = Depends(admin_only)):
    d = parse_date(body.date)
    if body.time not in schedule_for(d):
        raise HTTPException(400, "Horário fora do horário do estúdio.")
    if await db.bookings.find_one({"date": body.date, "time": body.time}):
        raise HTTPException(409, "Existe uma aula marcada neste horário.")
    await db.blocks.update_one({"date": body.date, "time": body.time},
                               {"$set": Block(date=body.date, time=body.time).to_mongo()}, upsert=True)
    return {"ok": True}


@api.delete("/blocks")
async def unblock_slot(date: str, time: str, user: User = Depends(admin_only)):
    await db.blocks.delete_one({"date": date, "time": time})
    return {"ok": True}


# ---------------------------------------------------------------- students
@api.get("/students")
async def list_students(user: User = Depends(admin_only)):
    settings = await get_settings()
    out = []
    async for s in db.users.find({"role": "student"}).sort("name", 1):
        st = User.from_mongo(s)
        out.append({**st.public(), "membership_info": membership_info(st.membership, settings["notice_days"]),
                    "next_booking": await next_booking(st.id)})
    return out


@api.post("/students")
async def create_student(body: StudentIn, user: User = Depends(admin_only)):
    if not body.password or len(body.password) < 6:
        raise HTTPException(400, "A palavra-passe deve ter pelo menos 6 caracteres.")
    st = User(email=str(body.email).lower().strip(), name=body.name.strip(), role="student", phone=body.phone or "",
              start_date=body.start_date or today_str(), password_hash=hash_pw(body.password))
    try:
        res = await db.users.insert_one(st.to_mongo())
    except DuplicateKeyError:
        raise HTTPException(409, "Já existe uma conta com este email.")
    st.id = str(res.inserted_id)
    return st.public()


@api.get("/students/{student_id}")
async def student_detail(student_id: str, user: User = Depends(admin_only)):
    st = await get_student(student_id)
    settings = await get_settings()
    workouts = [Workout.from_mongo(w).out() async for w in db.workouts.find({"student_id": st.id}).sort("name", 1)]
    weights = [WeightLog.from_mongo(x).out() async for x in db.weights.find({"student_id": st.id}).sort("date", -1).limit(2)]
    return {**st.public(), "membership_info": membership_info(st.membership, settings["notice_days"]),
            "next_booking": await next_booking(st.id), "workouts": workouts, "weights": weights}


@api.put("/students/{student_id}")
async def update_student(student_id: str, body: StudentIn, user: User = Depends(admin_only)):
    st = await get_student(student_id)
    upd = {"name": body.name.strip(), "email": str(body.email).lower().strip(), "phone": body.phone or "",
           "start_date": body.start_date or st.start_date}
    if body.password:
        if len(body.password) < 6:
            raise HTTPException(400, "A palavra-passe deve ter pelo menos 6 caracteres.")
        upd["password_hash"] = hash_pw(body.password)
    try:
        await db.users.update_one({"_id": ObjectId(student_id)}, {"$set": upd})
    except DuplicateKeyError:
        raise HTTPException(409, "Já existe uma conta com este email.")
    return (await get_student(student_id)).public()


@api.put("/students/{student_id}/membership")
async def update_membership(student_id: str, body: Membership, user: User = Depends(admin_only)):
    await get_student(student_id)
    if body.start and body.end and parse_date(body.end) < parse_date(body.start):
        raise HTTPException(400, "A data de fim deve ser posterior à data de início.")
    await db.users.update_one({"_id": ObjectId(student_id)}, {"$set": {"membership": body.model_dump()}})
    st = await get_student(student_id)
    settings = await get_settings()
    await check_membership_notice(st, settings["notice_days"])
    return membership_info(st.membership, settings["notice_days"])


@api.get("/memberships")
async def list_memberships(user: User = Depends(admin_only)):
    settings = await get_settings()
    out = []
    async for s in db.users.find({"role": "student"}).sort("name", 1):
        st = User.from_mongo(s)
        out.append({"student_id": st.id, "name": st.name, **membership_info(st.membership, settings["notice_days"])})
    order = {"Expirada": 0, "A terminar": 1, "Sem mensalidade": 2, "Ativa": 3}
    out.sort(key=lambda x: (order[x["status"]], x["days_left"] if x["days_left"] is not None else 9999))
    return {"notice_days": settings["notice_days"], "items": out}


@api.get("/membership")
async def my_membership(user: User = Depends(current_user)):
    settings = await get_settings()
    return membership_info(user.membership, settings["notice_days"])


@api.get("/settings")
async def read_settings(user: User = Depends(current_user)):
    return await get_settings()


@api.put("/settings")
async def write_settings(body: SettingsIn, user: User = Depends(admin_only)):
    if body.notice_days < 1 or body.notice_days > 30:
        raise HTTPException(400, "Indique entre 1 e 30 dias.")
    await db.settings.update_one({"key": "global"}, {"$set": {"notice_days": body.notice_days}}, upsert=True)
    return await get_settings()


# ---------------------------------------------------------------- workouts & loads
@api.get("/workouts")
async def list_workouts(student_id: Optional[str] = None, user: User = Depends(current_user)):
    sid = scope_student(user, student_id)
    return [Workout.from_mongo(w).out() async for w in db.workouts.find({"student_id": sid}).sort("name", 1)]


@api.get("/workouts/{workout_id}")
async def get_workout(workout_id: str, user: User = Depends(current_user)):
    if not ObjectId.is_valid(workout_id):
        raise HTTPException(404, "Treino não encontrado.")
    w = Workout.from_mongo(await db.workouts.find_one({"_id": ObjectId(workout_id)}))
    if not w or (user.role == "student" and w.student_id != user.id):
        raise HTTPException(404, "Treino não encontrado.")
    return w.out()


@api.post("/workouts")
async def create_workout(body: WorkoutIn, user: User = Depends(admin_only)):
    await get_student(body.student_id)
    if not body.name.strip():
        raise HTTPException(400, "Indique o nome do treino.")
    w = Workout(student_id=body.student_id, name=body.name.strip(), exercises=body.exercises)
    res = await db.workouts.insert_one(w.to_mongo())
    w.id = str(res.inserted_id)
    await log_load_changes(body.student_id, w, None)
    return w.out()


@api.put("/workouts/{workout_id}")
async def update_workout(workout_id: str, body: WorkoutIn, user: User = Depends(admin_only)):
    if not ObjectId.is_valid(workout_id):
        raise HTTPException(404, "Treino não encontrado.")
    old = Workout.from_mongo(await db.workouts.find_one({"_id": ObjectId(workout_id)}))
    if not old:
        raise HTTPException(404, "Treino não encontrado.")
    w = Workout(_id=workout_id, student_id=old.student_id, name=body.name.strip(), exercises=body.exercises)
    await db.workouts.replace_one({"_id": ObjectId(workout_id)}, w.to_mongo())
    await log_load_changes(old.student_id, w, old)
    return w.out()


@api.delete("/workouts/{workout_id}")
async def delete_workout(workout_id: str, user: User = Depends(admin_only)):
    if ObjectId.is_valid(workout_id):
        await db.workouts.delete_one({"_id": ObjectId(workout_id)})
    return {"ok": True}


@api.get("/loads")
async def list_loads(student_id: Optional[str] = None, user: User = Depends(current_user)):
    sid = scope_student(user, student_id)
    return [LoadLog.from_mongo(x).out() async for x in db.load_logs.find({"student_id": sid}).sort("date", 1)]


@api.post("/loads")
async def add_load(body: LoadIn, user: User = Depends(current_user)):
    sid = scope_student(user, body.student_id)
    d = body.date or today_str()
    parse_date(d)
    if body.load <= 0:
        raise HTTPException(400, "Indique uma carga válida.")
    log = LoadLog(student_id=sid, workout_id=body.workout_id, exercise_id=body.exercise_id,
                  exercise_name=body.exercise_name.strip(), load=body.load, reps=body.reps, date=d)
    await db.load_logs.update_one({"student_id": sid, "exercise_name": log.exercise_name, "date": d},
                                  {"$set": log.to_mongo()}, upsert=True)
    # keep the workout's current load in sync with the latest record
    if body.workout_id and body.exercise_id and ObjectId.is_valid(body.workout_id):
        await db.workouts.update_one({"_id": ObjectId(body.workout_id), "student_id": sid, "exercises.id": body.exercise_id},
                                     {"$set": {"exercises.$.load": body.load}})
    return log.out()


# ---------------------------------------------------------------- weights
@api.get("/weights")
async def list_weights(student_id: Optional[str] = None, user: User = Depends(current_user)):
    sid = scope_student(user, student_id)
    return [WeightLog.from_mongo(x).out() async for x in db.weights.find({"student_id": sid}).sort("date", 1)]


@api.post("/weights")
async def add_weight(body: WeightIn, user: User = Depends(admin_only)):
    await get_student(body.student_id)
    parse_date(body.date)
    if body.weight <= 0 or body.weight > 400:
        raise HTTPException(400, "Indique um peso válido.")
    w = WeightLog(student_id=body.student_id, weight=body.weight, date=body.date)
    res = await db.weights.insert_one(w.to_mongo())
    w.id = str(res.inserted_id)
    return w.out()


@api.put("/weights/{weight_id}")
async def update_weight(weight_id: str, body: WeightUpdate, user: User = Depends(admin_only)):
    if not ObjectId.is_valid(weight_id):
        raise HTTPException(404, "Registo não encontrado.")
    parse_date(body.date)
    await db.weights.update_one({"_id": ObjectId(weight_id)}, {"$set": {"weight": body.weight, "date": body.date}})
    return WeightLog.from_mongo(await db.weights.find_one({"_id": ObjectId(weight_id)})).out()


@api.delete("/weights/{weight_id}")
async def delete_weight(weight_id: str, user: User = Depends(admin_only)):
    if ObjectId.is_valid(weight_id):
        await db.weights.delete_one({"_id": ObjectId(weight_id)})
    return {"ok": True}


# ---------------------------------------------------------------- notifications
@api.get("/notifications")
async def list_notifications(user: User = Depends(current_user)):
    if user.role == "student":
        await check_membership_notice(user, (await get_settings())["notice_days"])
    return [Notification.from_mongo(n).out()
            async for n in db.notifications.find({"user_id": user.id}).sort("created_at", -1).limit(50)]


@api.post("/notifications/read-all")
async def read_all(user: User = Depends(current_user)):
    await db.notifications.update_many({"user_id": user.id, "read": False}, {"$set": {"read": True}})
    return {"ok": True}


# ---------------------------------------------------------------- startup / seed
async def seed():
    await db.users.create_index("email", unique=True)
    await db.bookings.create_index([("date", 1), ("time", 1)], unique=True)
    await db.blocks.create_index([("date", 1), ("time", 1)], unique=True)
    await db.notifications.create_index([("user_id", 1), ("created_at", -1)])

    admin = await db.users.find_one({"email": ADMIN_EMAIL})
    if not admin:
        await db.users.insert_one(User(email=ADMIN_EMAIL, name="Miguel Machado", role="admin",
                                       password_hash=hash_pw(ADMIN_PASSWORD)).to_mongo())
    elif not verify_pw(ADMIN_PASSWORD, admin["password_hash"]):
        await db.users.update_one({"_id": admin["_id"]}, {"$set": {"password_hash": hash_pw(ADMIN_PASSWORD)}})

    if await db.users.count_documents({"role": "student"}) > 0:
        return
    today = now_local().date()
    pw = hash_pw("Aluno2026!")
    demo = [
        ("João Silva", "joao@estudiomm.pt", "912 345 678", 4, 50, "Pago"),
        ("Maria Santos", "maria@estudiomm.pt", "913 222 111", 20, 50, "Pago"),
        ("Pedro Costa", "pedro@estudiomm.pt", "914 555 333", 2, 45, "Pendente"),
        ("Ana Ferreira", "ana@estudiomm.pt", "915 777 999", 26, 50, "Pago"),
    ]
    ids = []
    for name, email, phone, days_to_end, value, pay in demo:
        end = today + timedelta(days=days_to_end)
        m = Membership(start=(end - timedelta(days=30)).isoformat(), end=end.isoformat(), value=value, payment_status=pay)
        res = await db.users.insert_one(User(email=email, name=name, role="student", phone=phone,
                                             start_date=(today - timedelta(days=120)).isoformat(),
                                             password_hash=pw, membership=m).to_mongo())
        ids.append(str(res.inserted_id))

    plans = [
        ("Treino A — Parte superior", [("Supino com barra", 3, "10", 60, 90, "Manter técnica controlada."),
                                       ("Remada", 3, "10", 55, 90, ""),
                                       ("Desenvolvimento", 3, "8", 20, 75, "")]),
        ("Treino B — Parte inferior", [("Agachamento", 4, "8", 80, 120, "Descer até paralelo."),
                                       ("Peso morto romeno", 3, "10", 70, 90, ""),
                                       ("Prensa", 3, "12", 140, 90, "")]),
    ]
    for i, sid in enumerate(ids):
        factor = 1 - i * 0.12
        for wname, exs in plans:
            exercises = [Exercise(name=n, sets=s, reps=r, load=round(l * factor / 2.5) * 2.5, rest=rest, notes=nt)
                         for n, s, r, l, rest, nt in exs]
            res = await db.workouts.insert_one(Workout(student_id=sid, name=wname, exercises=exercises).to_mongo())
            wid = str(res.inserted_id)
            for e in exercises:
                for k in range(4):
                    d = (today - timedelta(days=7 * (3 - k) + 3)).isoformat()
                    load = e.load - (3 - k) * 2.5
                    await db.load_logs.insert_one(LoadLog(student_id=sid, workout_id=wid, exercise_id=e.id,
                                                          exercise_name=e.name, load=load, reps=e.reps, date=d).to_mongo())
        base = 78.0 - i * 9
        for k, delta in enumerate([0, -0.9, -1.2, -1.6]):
            d = (today - timedelta(days=14 * (3 - k) + 1)).isoformat()
            await db.weights.insert_one(WeightLog(student_id=sid, weight=round(base + delta, 1), date=d).to_mongo())

    # demo bookings: today and coming days
    def next_open(offset: int, hour: str):
        d = today + timedelta(days=offset)
        while not schedule_for(d) or hour not in schedule_for(d):
            d += timedelta(days=1)
        return d.isoformat()

    for sid, off, hour in [(ids[0], 2, "18:00"), (ids[1], 1, "11:00"), (ids[2], 3, "09:00"), (ids[3], 4, "10:00")]:
        dt = next_open(off, hour)
        try:
            await db.bookings.insert_one(Booking(student_id=sid, date=dt, time=hour).to_mongo())
        except DuplicateKeyError:
            pass
    if schedule_for(today):
        for sid, hour in [(ids[1], "21:00"), (ids[2], schedule_for(today)[-1])]:
            if hour in schedule_for(today) and not is_past(today.isoformat(), hour):
                try:
                    await db.bookings.insert_one(Booking(student_id=sid, date=today.isoformat(), time=hour).to_mongo())
                except DuplicateKeyError:
                    pass
    logger.info("Demo data seeded")


@app.on_event("startup")
async def on_startup():
    await seed()


app.include_router(api)


@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
