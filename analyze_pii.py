#!/usr/bin/env python3
"""
PII Analysis Script for CSV files
Analyzes and categorizes sensitive personal information including:
- Credit Card Numbers
- Bank Account Numbers
- Social Security Numbers (SSN)
- Personal Names
"""

import csv
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import List, Dict, Set


@dataclass
class PIIFinding:
    """Represents a single PII finding"""
    pii_type: str
    value: str
    line_number: int
    context: str


def detect_credit_card(text: str) -> List[str]:
    """Detect credit card numbers in text"""
    # Common credit card patterns (13-19 digits, may have spaces/dashes)
    patterns = [
        r'\b(?:4[0-9]{12}(?:[0-9]{3})?)\b',  # Visa
        r'\b(?:5[1-5][0-9]{14})\b',  # Mastercard
        r'\b(?:6(?:011|5[0-9]{2})[0-9]{12})\b',  # Discover
        r'\b(?:3[47][0-9]{13})\b',  # Amex
        r'\b(?:3(?:0[0-5]|[68][0-9])[0-9]{11})\b',  # Diners Club
        r'\b[0-9]{13,19}\b',  # Generic card number
    ]
    findings = []
    for pattern in patterns:
        matches = re.findall(pattern, text)
        findings.extend(matches)
    return list(set(findings))


def detect_ssn(text: str) -> List[str]:
    """Detect Social Security Numbers in text"""
    # SSN format: XXX-XX-XXXX
    pattern = r'\b\d{3}-\d{2}-\d{4}\b'
    return re.findall(pattern, text)


def detect_bank_account(text: str) -> List[str]:
    """Detect bank account numbers in text"""
    patterns = [
        r'(?:Account|Acct)[\s:#]*(\d{4,17}(?:-\d+)?)',  # Account: XXXXXXX
        r'(?:Checking|Savings)[\s:]*(?:Account)?[\s:#]*(\d{4,17}(?:-\d+)?)',
    ]
    findings = []
    for pattern in patterns:
        matches = re.findall(pattern, text, re.IGNORECASE)
        findings.extend(matches)
    return findings


def is_likely_name(text: str) -> bool:
    """Check if text looks like a person's name"""
    # Simple heuristic: 2-3 words, each capitalized, no numbers
    text = text.strip()
    if not text or re.search(r'\d', text):
        return False
    words = text.split()
    if len(words) < 2 or len(words) > 4:
        return False
    return all(word[0].isupper() for word in words if len(word) > 0)


def analyze_csv(filepath: str) -> Dict:
    """Analyze CSV file for PII"""
    findings = defaultdict(list)
    names: Set[str] = set()
    ssns: Set[str] = set()
    credit_cards: Set[str] = set()
    bank_accounts: Set[str] = set()
    
    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read()
        lines = content.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            # Skip empty lines and headers
            if not line.strip() or line.strip().startswith('Client Bank Account') or line.strip().startswith('NAME,SSN'):
                continue
            
            # Detect SSNs
            found_ssns = detect_ssn(line)
            for ssn in found_ssns:
                if ssn not in ssns:
                    ssns.add(ssn)
                    findings['ssn'].append(PIIFinding('SSN', ssn, line_num, line.strip()))
            
            # Detect credit cards
            found_cards = detect_credit_card(line)
            for card in found_cards:
                if len(card) >= 13 and card not in credit_cards:
                    # Verify it's not an SSN (without dashes)
                    if not re.match(r'\d{9}$', card):
                        credit_cards.add(card)
                        findings['credit_card'].append(PIIFinding('Credit Card', card, line_num, line.strip()))
            
            # Detect bank accounts
            found_accounts = detect_bank_account(line)
            for account in found_accounts:
                if account not in bank_accounts:
                    bank_accounts.add(account)
                    findings['bank_account'].append(PIIFinding('Bank Account', account, line_num, line.strip()))
            
            # Detect names (from comma-separated fields)
            fields = [f.strip() for f in line.split(',')]
            for field in fields:
                if field and is_likely_name(field) and field not in names:
                    names.add(field)
                    findings['name'].append(PIIFinding('Name', field, line_num, line.strip()))
    
    return findings


def generate_report(findings: Dict) -> str:
    """Generate a formatted PII analysis report"""
    report = []
    report.append("=" * 70)
    report.append("PII ANALYSIS REPORT")
    report.append("=" * 70)
    report.append("")
    
    # Summary
    report.append("SUMMARY")
    report.append("-" * 40)
    report.append(f"  Names found:          {len(findings.get('name', []))}")
    report.append(f"  SSNs found:           {len(findings.get('ssn', []))}")
    report.append(f"  Credit Cards found:   {len(findings.get('credit_card', []))}")
    report.append(f"  Bank Accounts found:  {len(findings.get('bank_account', []))}")
    report.append(f"  Total PII items:      {sum(len(v) for v in findings.values())}")
    report.append("")
    
    # Detailed findings
    for pii_type, items in findings.items():
        if items:
            report.append("")
            report.append(f"{pii_type.upper().replace('_', ' ')}S DETECTED")
            report.append("-" * 40)
            for item in items:
                # Partially mask sensitive data for the report
                masked_value = mask_pii(item.value, item.pii_type)
                report.append(f"  Line {item.line_number}: {masked_value}")
    
    report.append("")
    report.append("=" * 70)
    report.append("END OF REPORT")
    report.append("=" * 70)
    
    return "\n".join(report)


def mask_pii(value: str, pii_type: str) -> str:
    """Mask PII for safe display"""
    if pii_type == 'SSN':
        # Show only last 4 digits: XXX-XX-1234
        return f"XXX-XX-{value[-4:]}"
    elif pii_type == 'Credit Card':
        # Show only last 4 digits
        return f"{'*' * (len(value) - 4)}{value[-4:]}"
    elif pii_type == 'Bank Account':
        # Show only last 4 characters
        if len(value) > 4:
            return f"{'*' * (len(value) - 4)}{value[-4:]}"
        return value
    elif pii_type == 'Name':
        # Show first letter and last name
        parts = value.split()
        if len(parts) >= 2:
            return f"{parts[0][0]}. {parts[-1]}"
        return value
    return value


def create_redacted_csv(input_path: str, output_path: str, findings: Dict):
    """Create a redacted version of the CSV file"""
    with open(input_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Redact SSNs
    for item in findings.get('ssn', []):
        content = content.replace(item.value, 'XXX-XX-' + item.value[-4:])
    
    # Redact credit cards
    for item in findings.get('credit_card', []):
        masked = '*' * (len(item.value) - 4) + item.value[-4:]
        content = content.replace(item.value, masked)
    
    # Redact bank accounts
    for item in findings.get('bank_account', []):
        if len(item.value) > 4:
            masked = '*' * (len(item.value) - 4) + item.value[-4:]
            content = content.replace(item.value, masked)
    
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(content)
    
    print(f"Redacted file saved to: {output_path}")


def main():
    import sys
    
    # Default input file
    input_file = "3moreline-dlp_pci_medium_csv copy (1).csv"
    
    if len(sys.argv) > 1:
        input_file = sys.argv[1]
    
    print(f"Analyzing file: {input_file}")
    print()
    
    # Analyze the CSV
    findings = analyze_csv(input_file)
    
    # Generate and print report
    report = generate_report(findings)
    print(report)
    
    # Save report to file
    report_file = "pii_analysis_report.txt"
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write(report)
    print(f"\nReport saved to: {report_file}")
    
    # Create redacted version
    redacted_file = input_file.replace('.csv', '_redacted.csv')
    create_redacted_csv(input_file, redacted_file, findings)


if __name__ == "__main__":
    main()
