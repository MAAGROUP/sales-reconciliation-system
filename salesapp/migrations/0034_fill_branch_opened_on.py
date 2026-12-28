"""Fill Branch.opened_on from the branch opening list (Dec 2026).

Branches are matched by branch code; a code that is not in the database is skipped.
Branches not listed here (no opening date known yet) keep an empty date and are
filled in by hand on the branch edit page.
"""
import datetime

from django.db import migrations

D = datetime.date

OPENED_ON = {
    # Boom
    'B-MU002': D(2017, 4, 30),   # Maabilah
    'B-DA001': D(2021, 9, 27),   # Nizwa
    'B-MU005': D(2022, 1, 20),   # Al Khuwayr (cloud kitchen)
    'B-BA001': D(2025, 6, 12),   # Sohar (Sohar Gate cloud kitchen)
    # Kucu
    'K-MU001': D(2022, 11, 10),  # Al Khoudh
    'K-MU002': D(2023, 3, 1),    # Maabilah (Nuzha)
    'K-DA001': D(2023, 5, 15),   # Nizwa
    'K-MU003': D(2023, 8, 1),    # Al Amarat
    'K-MU004': D(2023, 8, 31),   # Al Khuwair (take away)
    'K-MU005': D(2024, 1, 25),   # Mall of Oman
    'K-BA001': D(2024, 2, 28),   # Sohar (Sohar Gate)
    'K-BA002': D(2024, 5, 24),   # Sohar City Center
    'K-BA003': D(2024, 8, 21),   # Al Rustaq
    'K-MU006': D(2024, 9, 29),   # Al Mawaleh North
    'K-DA002': D(2024, 12, 27),  # Nizwa Al Aqur
    'K-BA004': D(2025, 2, 5),    # Al Suwayq
    'K-MU007': D(2025, 3, 19),   # Avenues Mall
    'K-BA005': D(2025, 3, 26),   # Barka
    'K-MU008': D(2025, 4, 28),   # Al Mawaleh South
    'K-BA006': D(2025, 6, 25),   # Al Musannah
    'K-MU009': D(2025, 6, 30),   # Al Khuwair 2 (dine in)
    'K-SH001': D(2025, 7, 9),    # Sur
    'K-MU010': D(2025, 9, 5),    # City Center Qurum
    'K-MU011': D(2025, 12, 27),  # Al Khoudh Yas Mart
    'K-BA007': D(2026, 1, 12),   # Shinas
    'K-DH001': D(2026, 1, 28),   # Ibri
    'K-MU013': D(2026, 4, 27),   # Al Maabilah 7
    'K-DH002': D(2026, 5, 24),   # Al Buraimi
    'K-MU016': D(2026, 5, 25),   # Maabilah Industrial
    'K-MU012': D(2026, 11, 29),  # City Center Al Mawaleh (City Center Muscat)
    # Thoum
    'T-MU002': D(2024, 12, 11),  # Maabilah
    'T-BA001': D(2025, 2, 17),   # Sohar (Sohar Gate)
    'T-MU003': D(2025, 4, 24),   # Al Hail (cloud kitchen)
    # Mishmisha
    'M-MU001': D(2026, 1, 26),   # Al Khoud
    'M-MU002': D(2026, 8, 5),    # Al Ghubra
    # Cartoon
    'C-MU001': D(2026, 5, 3),    # Al Khuwair
}

# Branches whose code is not known here, matched by name instead: (brand word, part of the name).
OPENED_ON_BY_NAME = [
    ('Kucu', 'Ansab', D(2026, 11, 2)),   # Al Ansab
]


def fill(apps, schema_editor):
    Branch = apps.get_model('salesapp', 'Branch')
    for code, opened in OPENED_ON.items():
        Branch.objects.filter(code__iexact=code).update(opened_on=opened)
    for brand, part, opened in OPENED_ON_BY_NAME:
        Branch.objects.filter(name__istartswith=brand + ' ', name__icontains=part).update(opened_on=opened)


class Migration(migrations.Migration):

    dependencies = [
        ('salesapp', '0033_branch_opened_on'),
    ]

    operations = [
        migrations.RunPython(fill, migrations.RunPython.noop),
    ]
