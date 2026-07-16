from dataclasses import dataclass
from decimal import Decimal
from typing import Iterable

from app.models import Transaction


KNOWN_CATEGORIES = {
    "alimentação": "Alimentação",
    "educação": "Educação",
    "serviços": "Serviços",
    "tecnologia": "Tecnologia",
    "vestuário": "Vestuário",
    "outros": "Outros",
}


@dataclass(frozen=True)
class FinancialFacts:
    transaction_count: int
    income: Decimal
    expenses: Decimal
    net: Decimal
    expenses_by_category: dict[str, Decimal]

    def to_llm_payload(self) -> dict[str, object]:
        return {
            "transaction_count": self.transaction_count,
            "income": _money(self.income),
            "expenses": _money(self.expenses),
            "net": _money(self.net),
            "expenses_by_category": {
                category: _money(amount)
                for category, amount in sorted(self.expenses_by_category.items())
            },
        }


def calculate_financial_facts(
    transactions: Iterable[Transaction],
) -> FinancialFacts:
    transaction_list = list(transactions)
    income = Decimal("0")
    expenses = Decimal("0")
    expenses_by_category: dict[str, Decimal] = {}

    for transaction in transaction_list:
        amount = Decimal(transaction.amount)
        if amount >= 0:
            income += amount
            continue

        absolute_amount = abs(amount)
        expenses += absolute_amount
        category = _safe_category(transaction.category)
        expenses_by_category[category] = (
            expenses_by_category.get(category, Decimal("0")) + absolute_amount
        )

    return FinancialFacts(
        transaction_count=len(transaction_list),
        income=income,
        expenses=expenses,
        net=income - expenses,
        expenses_by_category=expenses_by_category,
    )


def render_deterministic_summary(facts: FinancialFacts) -> str:
    category_summary = ", ".join(
        f"{category}: R$ {_money(amount)}"
        for category, amount in sorted(facts.expenses_by_category.items())
    ) or "nenhuma despesa"

    return (
        f"Foram analisadas {facts.transaction_count} transações. "
        f"Entradas: R$ {_money(facts.income)}; "
        f"saídas: R$ {_money(facts.expenses)}; "
        f"saldo do período: R$ {_money(facts.net)}. "
        f"Despesas por categoria: {category_summary}."
    )


def _safe_category(value: str | None) -> str:
    if not value:
        return "Outros"
    return KNOWN_CATEGORIES.get(value.casefold(), "Outros")


def _money(value: Decimal) -> str:
    return f"{value.quantize(Decimal('0.01')):.2f}"
