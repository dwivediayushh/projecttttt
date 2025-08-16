import streamlit as st
import pandas as pd
import plotly.express as px
import re
from fpdf import FPDF  # For PDF export

# Function to parse the log data
def parse_log_data(log_lines):
    log_entries = []
    for line in log_lines:
        ssh_login_success = re.search(r'Accepted .* for (.*?) from (\d+\.\d+\.\d+\.\d+)', line)
        ssh_login_failure = re.search(r'error: PAM: Authentication failed for (.*?) from (\d+\.\d+\.\d+\.\d+)', line)

        if ssh_login_success:
            username = ssh_login_success.group(1)
            ip_address = ssh_login_success.group(2)
            status = 'success'
            timestamp = line[:15]
            log_entries.append({'timestamp': timestamp, 'username': username, 'ip_address': ip_address, 'status': status})

        elif ssh_login_failure:
            username = ssh_login_failure.group(1)
            ip_address = ssh_login_failure.group(2)
            status = 'failed'
            timestamp = line[:15]
            log_entries.append({'timestamp': timestamp, 'username': username, 'ip_address': ip_address, 'status': status})

    return pd.DataFrame(log_entries)

# Function to convert DataFrame to PDF
def df_to_pdf(df, fileobj):
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Arial", size=12)

    # Add column headers
    col_width = pdf.w / (len(df.columns) + 1)
    for col in df.columns:
        pdf.cell(col_width, 10, col, border=1)
    pdf.ln()

    # Add rows
    for i in range(len(df)):
        for col in df.columns:
            pdf.cell(col_width, 10, str(df.iloc[i][col]), border=1)
        pdf.ln()

    pdf.output()

# Title
st.title("Cybersecurity Log Analysis Dashboard")
st.markdown("### Analyze SSH login attempts to identify security trends and anomalies.")

# File upload
uploaded_file = st.file_uploader("Upload your syslog file", type=["log", "txt"])

if uploaded_file is not None:
    log_lines = uploaded_file.read().decode("utf-8").splitlines()
    df = parse_log_data(log_lines)

    # Sidebar for filters and buttons
    st.sidebar.header("User Controls")
    status_filter = st.sidebar.selectbox("Select Status", ['All', 'Success', 'Failed'])

    # Top 10 display buttons in sidebar
    if st.sidebar.button("Top 10 Successful Logins"):
        top_success_users = (
            df[df['status'] == 'success']
            .groupby('username')
            .size()
            .reset_index(name='success_count')
            .sort_values(by='success_count', ascending=False)
            .head(10)
        )
        st.sidebar.dataframe(top_success_users)

    if st.sidebar.button("Top 10 Failed Logins"):
        top_failed_users = (
            df[df['status'] == 'failed']
            .groupby('username')
            .size()
            .reset_index(name='failed_count')
            .sort_values(by='failed_count', ascending=False)
            .head(10)
        )
        st.sidebar.dataframe(top_failed_users)

    # Filter
    if status_filter == 'Success':
        filtered_data = df[df['status'] == 'success']
    elif status_filter == 'Failed':
        filtered_data = df[df['status'] == 'failed']
    else:
        filtered_data = df

    # Data display
    st.subheader("Filtered Log Data")
    st.dataframe(filtered_data)

    # CSV download
    csv = filtered_data.to_csv(index=False)
    st.download_button("Download Filtered Data (CSV)", csv, "filtered_data.csv", "text/csv")

    # PDF download
    pdf_filename = "filtered_data.pdf"
    df_to_pdf(filtered_data, pdf_filename)
    with open(pdf_filename, "rb") as pdf_file:
        st.download_button("Download Filtered Data (PDF)", pdf_file, pdf_filename, "application/pdf")

    # Visualization - Failed per IP
    fail = df[df['status'] == 'failed']
    fail_count = fail.groupby('ip_address').size().reset_index(name='failed_count')
    fig_fail = px.bar(fail_count, x='ip_address', y='failed_count', title='Failed Logins per IP Address', color='failed_count')
    st.plotly_chart(fig_fail)

    # Pie chart
    status_count = df['status'].value_counts().reset_index()
    status_count.columns = ['Status', 'Count']
    fig_pie = px.pie(status_count, names='Status', values='Count', title='Success vs Failure Distribution')
    st.plotly_chart(fig_pie)

    # Time-based
    df['timestamp'] = pd.to_datetime(df['timestamp'], format='%b %d %H:%M:%S', errors='coerce')
    time_series = df.groupby(df['timestamp'].dt.floor('H')).size().reset_index(name='count')
    time_series['status'] = 'Total Attempts'
    success_series = df[df['status'] == 'success'].groupby(df['timestamp'].dt.floor('H')).size().reset_index(name='count')
    success_series['status'] = 'Success'
    failure_series = df[df['status'] == 'failed'].groupby(df['timestamp'].dt.floor('H')).size().reset_index(name='count')
    failure_series['status'] = 'Failure'
    combined_series = pd.concat([success_series, failure_series, time_series], ignore_index=True)
    fig_time = px.line(combined_series, x='timestamp', y='count', color='status', title='SSH Login Attempts Over Time', markers=True)
    st.plotly_chart(fig_time)

    # IP Analysis
    st.subheader("IP Address Analysis")
    ip_analysis = df.groupby(['ip_address', 'status']).size().reset_index(name='count')
    st.dataframe(ip_analysis)

    anomalies = ip_analysis[(ip_analysis['status'] == 'failed') & (ip_analysis['count'] > 2)]
    if not anomalies.empty:
        st.write("Anomalous IP Addresses (High Failed Attempts):")
        st.dataframe(anomalies)

    # Insights
    st.subheader("Insights")
    st.write(f"Total Log Entries: {len(df)}")
    st.write(f"Total Successes: {df['status'].value_counts().get('success', 0)}")
    st.write(f"Total Failures: {df['status'].value_counts().get('failed', 0)}")
    st.write(f"Unique Users: {df['username'].nunique()}")
    st.write(f"Unique IP Addresses: {df['ip_address'].nunique()}")

else:
    st.warning("Please upload a syslog file to analyze.")
