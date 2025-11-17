from fastapi import FastAPI, APIRouter, HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict
from typing import List, Optional
import uuid
from datetime import datetime, timezone, timedelta
import jwt
from passlib.context import CryptContext
from contextlib import asynccontextmanager

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# JWT Configuration
JWT_SECRET = os.environ.get('JWT_SECRET', 'your-secret-key-change-in-production')
JWT_ALGORITHM = 'HS256'
JWT_EXPIRATION_HOURS = 24 * 7  # 7 days

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Security
security = HTTPBearer()

# Lifespan event handler
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    yield
    # Shutdown
    client.close()

# Create the main app
app = FastAPI(lifespan=lifespan)
api_router = APIRouter(prefix="/api")


# ============= Models =============

class User(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str
    password: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class UserRegister(BaseModel):
    username: str
    password: str

class UserLogin(BaseModel):
    username: str
    password: str

class Token(BaseModel):
    token: str
    username: str

class Customer(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    phone: str
    address: str
    principal_amount: float
    interest_rate: float
    start_date: str
    status: str = "active"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class CustomerCreate(BaseModel):
    name: str
    phone: str
    address: str
    principal_amount: float
    interest_rate: float
    start_date: str
    status: Optional[str] = "active"

class CustomerUpdate(BaseModel):
    name: Optional[str] = None
    phone: Optional[str] = None
    address: Optional[str] = None
    principal_amount: Optional[float] = None
    interest_rate: Optional[float] = None
    start_date: Optional[str] = None
    status: Optional[str] = None

class Payment(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    customer_id: str
    payment_date: str
    paid_amount: float
    interest_amount: float
    balance: float
    note: Optional[str] = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class PaymentCreate(BaseModel):
    payment_date: str
    paid_amount: float
    interest_amount: float
    note: Optional[str] = ""

class Transaction(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    transaction_type: str  # "deposit" or "withdrawal"
    amount: float
    transaction_date: str
    note: Optional[str] = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class TransactionCreate(BaseModel):
    transaction_type: str
    amount: float
    transaction_date: str
    note: Optional[str] = ""


# ============= Helper Functions =============

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_token(username: str) -> str:
    expiration = datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS)
    payload = {
        "sub": username,
        "exp": expiration
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> str:
    try:
        token = credentials.credentials
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication credentials"
            )
        return username
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired"
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )


# ============= Auth Routes =============

@api_router.post("/auth/register", response_model=Token)
async def register(user_data: UserRegister):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already exists"
        )

    # Create new user
    user = User(
        username=user_data.username,
        password=hash_password(user_data.password)
    )

    doc = user.model_dump()
    doc['created_at'] = doc['created_at'].isoformat()
    await db.users.insert_one(doc)

    # Generate token
    token = create_token(user.username)
    return Token(token=token, username=user.username)

@api_router.post("/auth/login", response_model=Token)
async def login(credentials: UserLogin):
    # Find user
    user = await db.users.find_one({"username": credentials.username})
    if not user or not verify_password(credentials.password, user["password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password"
        )

    # Generate token
    token = create_token(user["username"])
    return Token(token=token, username=user["username"])


# ============= Dashboard Routes =============

@api_router.get("/dashboard/summary")
async def get_dashboard_summary(current_user: str = Depends(get_current_user)):
    # Get all customers
    customers = await db.customers.find({"status": "active"}, {"_id": 0}).to_list(1000)

    # Get all payments
    payments = await db.payments.find({}, {"_id": 0}).to_list(10000)

    total_customers = len(customers)
    total_principal = sum(c["principal_amount"] for c in customers)

    # Calculate totals
    total_paid = sum(p["paid_amount"] for p in payments)
    total_interest = sum(p["interest_amount"] for p in payments)

    # Calculate balance for each customer
    total_balance = 0
    for customer in customers:
        customer_payments = [p for p in payments if p["customer_id"] == customer["id"]]
        customer_paid = sum(p["paid_amount"] for p in customer_payments)
        customer_interest = sum(p["interest_amount"] for p in customer_payments)
        monthly_interest = customer["principal_amount"] * (customer["interest_rate"] / 100)

        # Calculate months elapsed
        start_date = datetime.fromisoformat(customer["start_date"])
        if start_date.tzinfo is None:
            start_date = start_date.replace(tzinfo=timezone.utc)
        months_elapsed = ((datetime.now(timezone.utc) - start_date).days // 30) + 1
        total_interest_accumulated = monthly_interest * months_elapsed

        balance = customer["principal_amount"] + total_interest_accumulated - customer_paid
        total_balance += balance

    # Monthly summary for last 6 months
    monthly_summary = []
    now = datetime.now(timezone.utc)

    for i in range(5, -1, -1):
        month_date = now - timedelta(days=30 * i)
        month_name = month_date.strftime("%b")

        # Filter payments for this month
        month_payments = [
            p for p in payments
            if datetime.fromisoformat(p["payment_date"]).month == month_date.month and
               datetime.fromisoformat(p["payment_date"]).year == month_date.year
        ]

        month_paid = sum(p["paid_amount"] for p in month_payments)
        month_interest = sum(p["interest_amount"] for p in month_payments)

        monthly_summary.append({
            "month": month_name,
            "paid": round(month_paid, 2),
            "interest": round(month_interest, 2)
        })

    return {
        "total_customers": total_customers,
        "total_balance": round(total_balance, 2),
        "total_paid": round(total_paid, 2),
        "total_interest": round(total_interest, 2),
        "monthly_summary": monthly_summary
    }


# ============= Customer Routes =============

@api_router.get("/customers", response_model=List[Customer])
async def get_customers(current_user: str = Depends(get_current_user)):
    customers = await db.customers.find({}, {"_id": 0}).to_list(1000)
    for customer in customers:
        if isinstance(customer['created_at'], str):
            customer['created_at'] = datetime.fromisoformat(customer['created_at'])
    return customers

@api_router.post("/customers", response_model=Customer)
async def create_customer(customer_data: CustomerCreate, current_user: str = Depends(get_current_user)):
    customer = Customer(**customer_data.model_dump())
    doc = customer.model_dump()
    doc['created_at'] = doc['created_at'].isoformat()
    await db.customers.insert_one(doc)
    return customer

@api_router.get("/customers/{customer_id}", response_model=Customer)
async def get_customer(customer_id: str, current_user: str = Depends(get_current_user)):
    customer = await db.customers.find_one({"id": customer_id}, {"_id": 0})
    if not customer:
        raise HTTPException(status_code=404, detail="Customer not found")
    if isinstance(customer['created_at'], str):
        customer['created_at'] = datetime.fromisoformat(customer['created_at'])
    return customer

@api_router.put("/customers/{customer_id}", response_model=Customer)
async def update_customer(customer_id: str, customer_data: CustomerUpdate, current_user: str = Depends(get_current_user)):
    update_data = {k: v for k, v in customer_data.model_dump().items() if v is not None}

    if not update_data:
        raise HTTPException(status_code=400, detail="No fields to update")

    result = await db.customers.update_one(
        {"id": customer_id},
        {"$set": update_data}
    )

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Customer not found")

    customer = await db.customers.find_one({"id": customer_id}, {"_id": 0})
    if isinstance(customer['created_at'], str):
        customer['created_at'] = datetime.fromisoformat(customer['created_at'])
    return customer

@api_router.delete("/customers/{customer_id}")
async def delete_customer(customer_id: str, current_user: str = Depends(get_current_user)):
    result = await db.customers.delete_one({"id": customer_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Customer not found")

    # Also delete related payments
    await db.payments.delete_many({"customer_id": customer_id})

    return {"message": "Customer deleted successfully"}


# ============= Payment Routes =============

@api_router.get("/customers/{customer_id}/payments", response_model=List[Payment])
async def get_payments(customer_id: str, current_user: str = Depends(get_current_user)):
    payments = await db.payments.find({"customer_id": customer_id}, {"_id": 0}).to_list(1000)
    for payment in payments:
        if isinstance(payment['created_at'], str):
            payment['created_at'] = datetime.fromisoformat(payment['created_at'])
    return payments

@api_router.post("/customers/{customer_id}/payments", response_model=Payment)
async def create_payment(customer_id: str, payment_data: PaymentCreate, current_user: str = Depends(get_current_user)):
    # Get customer
    customer = await db.customers.find_one({"id": customer_id}, {"_id": 0})
    if not customer:
        raise HTTPException(status_code=404, detail="Customer not found")

    # Get all payments for this customer
    previous_payments = await db.payments.find({"customer_id": customer_id}, {"_id": 0}).to_list(1000)

    # Calculate balance
    total_paid = customer["principal_amount"] - (sum(p["paid_amount"] for p in previous_payments) + payment_data.paid_amount)
    total_interest_paid = sum(p["interest_amount"] for p in previous_payments) + payment_data.interest_amount

    # Calculate accumulated interest
    monthly_interest = customer["principal_amount"] * (customer["interest_rate"] / 100)
    start_date = datetime.fromisoformat(customer["start_date"])
    if start_date.tzinfo is None:
        start_date = start_date.replace(tzinfo=timezone.utc)
    months_elapsed = ((datetime.now(timezone.utc) - start_date).days // 30) + 1
    total_interest_accumulated = monthly_interest * months_elapsed

    # Balance = Principal + Interest Accumulated - Total Paid
    balance = total_paid

    payment = Payment(
        customer_id=customer_id,
        payment_date=payment_data.payment_date,
        paid_amount=payment_data.paid_amount,
        interest_amount=payment_data.interest_amount,
        balance=round(balance, 2),
        note=payment_data.note or ""
    )

    doc = payment.model_dump()
    doc['created_at'] = doc['created_at'].isoformat()
    await db.payments.insert_one(doc)
    
    # Check if principal amount is fully paid and update customer status to "closed"
    total_principal_paid = sum(p["paid_amount"] for p in previous_payments) + payment_data.paid_amount
    if total_principal_paid >= customer["principal_amount"]:
        # Update customer status to closed when fully paid
        await db.customers.update_one(
            {"id": customer_id},
            {"$set": {"status": "closed"}}
        )
    
    return payment

@api_router.delete("/payments/{payment_id}")
async def delete_payment(payment_id: str, current_user: str = Depends(get_current_user)):
    # Get the payment to find customer_id
    payment = await db.payments.find_one({"id": payment_id}, {"_id": 0})
    if not payment:
        raise HTTPException(status_code=404, detail="Payment not found")
    
    customer_id = payment["customer_id"]
    
    # Delete the payment
    result = await db.payments.delete_one({"id": payment_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Payment not found")
    
    # Recalculate total paid and update customer status if needed
    customer = await db.customers.find_one({"id": customer_id}, {"_id": 0})
    if customer:
        # Get all remaining payments
        remaining_payments = await db.payments.find({"customer_id": customer_id}, {"_id": 0}).to_list(1000)
        total_principal_paid = sum(p["paid_amount"] for p in remaining_payments)
        
        # Update customer status based on remaining balance
        if total_principal_paid >= customer["principal_amount"]:
            # Still fully paid, keep status as closed
            await db.customers.update_one(
                {"id": customer_id},
                {"$set": {"status": "closed"}}
            )
        else:
            # Not fully paid anymore, change status back to active
            await db.customers.update_one(
                {"id": customer_id},
                {"$set": {"status": "active"}}
            )
    
    return {"message": "Payment deleted successfully"}


# ============= Wallet Routes =============

@api_router.get("/wallet/stats")
async def get_wallet_stats(current_user: str = Depends(get_current_user)):
    customers = await db.customers.find({"status": "active"}, {"_id": 0}).to_list(1000)
    payments = await db.payments.find({}, {"_id": 0}).to_list(10000)
    transactions = await db.transactions.find({}, {"_id": 0}).to_list(1000)

    # Calculate total invested in customers (principal amounts)
    total_invested_customers = sum(c["principal_amount"] for c in customers)

    # Calculate manual deposits and withdrawals
    total_deposits = sum(t["amount"] for t in transactions if t["transaction_type"] == "deposit")
    total_withdrawals = sum(t["amount"] for t in transactions if t["transaction_type"] == "withdrawal")
    total_paid_customers = sum(p["paid_amount"] for p in payments)

    # Calculate interest received from payments and transactions
    total_interest_received = sum(p["interest_amount"] for p in payments)
    interest_deposits = sum(t["amount"] for t in transactions if t["transaction_type"] == "interest_deposit")
    interest_withdrawals = sum(t["amount"] for t in transactions if t["transaction_type"] == "interest_withdrawal")

    # Calculate total and net interest
    net_interest = total_interest_received + interest_deposits - interest_withdrawals

    # Calculate total capital (invested + deposits - withdrawals)
    total_capital =   total_deposits - total_withdrawals -total_invested_customers

    # Calculate outstanding amount (only principal, without interest)
    outstanding = 0
    for customer in customers:
        customer_payments = [p for p in payments if p["customer_id"] == customer["id"]]
        customer_paid = sum(p["paid_amount"] for p in customer_payments)

        # Outstanding is just principal minus payments
        balance = customer["principal_amount"] - customer_paid
        outstanding += balance

    total_capital = total_capital + total_paid_customers+ total_interest_received

    return {
        "total_capital": round(total_capital, 2),
        "manual_deposits": round(total_deposits, 2),
        "manual_withdrawals": round(total_withdrawals, 2),
        "net_capital": round(total_deposits - total_withdrawals, 2),
        "returns_received": round(total_interest_received, 2),
        "interest_earned": round(total_interest_received, 2),
        "outstanding": round(outstanding, 2)
    }


# ============= Transaction Routes =============

@api_router.get("/transactions", response_model=List[Transaction])
async def get_transactions(current_user: str = Depends(get_current_user)):
    transactions = await db.transactions.find({}, {"_id": 0}).to_list(1000)
    for transaction in transactions:
        if isinstance(transaction['created_at'], str):
            transaction['created_at'] = datetime.fromisoformat(transaction['created_at'])
    return transactions

@api_router.post("/transactions", response_model=Transaction)
async def create_transaction(transaction_data: TransactionCreate, current_user: str = Depends(get_current_user)):
    valid_types = ["deposit", "withdrawal", "interest_deposit", "interest_withdrawal"]
    if transaction_data.transaction_type not in valid_types:
        raise HTTPException(status_code=400, detail=f"Transaction type must be one of: {', '.join(valid_types)}")

    if transaction_data.amount <= 0:
        raise HTTPException(status_code=400, detail="Amount must be greater than 0")

    transaction = Transaction(**transaction_data.model_dump())
    doc = transaction.model_dump()
    doc['created_at'] = doc['created_at'].isoformat()
    await db.transactions.insert_one(doc)
    return transaction

@api_router.delete("/transactions/{transaction_id}")
async def delete_transaction(transaction_id: str, current_user: str = Depends(get_current_user)):
    result = await db.transactions.delete_one({"id": transaction_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Transaction not found")
    return {"message": "Transaction deleted successfully"}


# ============= Health Check =============

@app.get("/health")
async def health_check():
    """Health check endpoint for monitoring"""
    try:
        # Test database connection
        await db.admin.command('ping')
        return {
            "status": "healthy",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "database": "connected"
        }
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database connection failed: {str(e)}"
        )

# ============= Include Router =============

app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)
