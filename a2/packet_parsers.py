# Parse Ethernet header
def parse_ethernet_header(hex_data):
    dest_mac = ':'.join(hex_data[i:i+2] for i in range(0, 12, 2))
    source_mac = ':'.join(hex_data[i:i+2] for i in range(12, 24, 2))
    ether_type = hex_data[24:28]

    print(f"Ethernet Header:")
    print(f"  {'Destination MAC:':<25} {hex_data[0:12]:<20} | {dest_mac}")
    print(f"  {'Source MAC:':<25} {hex_data[12:24]:<20} | {source_mac}")
    print(f"  {'EtherType:':<25} {ether_type:<20} | {int(ether_type, 16)}")

    payload = hex_data[28:]

    # Route payload based on EtherType
    if ether_type == "0806":  # ARP
        parse_arp_header(payload)
    elif ether_type == "0800":  # IPv4
        parse_ipv4_header(payload)
    elif ether_type == "86dd":  # IPv6
        parse_ipv6_header(payload)
    else:
        print(f"  {'Unknown EtherType:':<25} {ether_type:<20} | {int(ether_type, 16)}")
        print("  No parser available for this EtherType.")

    return ether_type, payload


def parse_arp_header(hex_data):
    hardware_type = hex_data[0:4]
    protocol_type = hex_data[4:8]
    hardware_size = hex_data[8:10]
    protocol_size = hex_data[10:12]
    operation_code = hex_data[12:16]
    src_mac = hex_data[16:28]
    src_ip = hex_data[28:36]
    dst_mac = hex_data[36:48]
    dst_ip = hex_data[48:56]
    
    src_mac_readable = ':'.join(src_mac[i:i+2] for i in range(0, 12, 2))
    src_ip_readable = '.'.join(str(int(src_ip[i:i+2], 16)) for i in range(0, 8, 2))
    dst_mac_readable = ':'.join(dst_mac[i:i+2] for i in range(0, 12, 2))
    dst_ip_readable = '.'.join(str(int(dst_ip[i:i+2], 16)) for i in range(0, 8, 2))
    
    print(f"ARP Header:")
    print(f"  Hardware Type:              {hardware_type:<20} | {int(hardware_type, 16)}")
    print(f"  Protocol Type:              {protocol_type:<20} | {int(protocol_type, 16)}")
    print(f"  Hardware Size:              {hardware_size:<20} | {int(hardware_size, 16)}")
    print(f"  Protocol Size:              {protocol_size:<20} | {int(protocol_size, 16)}")
    print(f"  Operation:                  {operation_code:<20} | {int(operation_code, 16)}")
    print(f"  Sender MAC:                 {src_mac:<20} | {src_mac_readable}")
    print(f"  Sender IP:                  {src_ip:<20} | {src_ip_readable}")
    print(f"  Target MAC:                 {dst_mac:<20} | {dst_mac_readable}")
    print(f"  Target IP:                  {dst_ip:<20} | {dst_ip_readable}")


def parse_ipv4_header(hex_data):
    version_ihl = hex_data[0:2]
    version = int(version_ihl[0], 16)
    ihl = int(version_ihl[1], 16)
    header_length_bytes = ihl * 4
    
    total_length = hex_data[4:8]
    flags_frag = hex_data[12:16]

    flags_frag_int = int(flags_frag, 16)
    flags_binary = bin(flags_frag_int)[2:].zfill(16)
    reserved = int(flags_binary[0])
    df = int(flags_binary[1])
    mf = int(flags_binary[2])
    frag_offset_bits = flags_binary[3:]
    frag_offset = int(frag_offset_bits, 2)
    
    protocol = hex_data[18:20]
    src_ip = hex_data[24:32]
    dst_ip = hex_data[32:40]
    
    src_ip_readable = '.'.join(str(int(src_ip[i:i+2], 16)) for i in range(0, 8, 2))
    dst_ip_readable = '.'.join(str(int(dst_ip[i:i+2], 16)) for i in range(0, 8, 2))
    
    print(f"IPv4 Header:")
    print(f"  {'Version:':<25} {version:<20} | {version}")
    print(f"  {'Header Length:':<25} {ihl:<20} | {header_length_bytes} bytes")
    print(f"  {'Total Length:':<25} {total_length:<20} | {int(total_length, 16)}")
    print(f"  {'Flags & Frag Offset:':<25} {flags_frag:<20} | {flags_binary}")
    print(f"    {'Reserved:':<23} {reserved}")
    print(f"    {'DF (Do not Fragment):':<21} {df}")
    print(f"    {'MF (More Fragments):':<21} {mf}")
    print(f"    {'Fragment Offset:':<21} {hex(frag_offset)} | {frag_offset}")
    print(f"  {'Protocol:':<25} {protocol:<20} | {int(protocol, 16)}")
    print(f"  {'Source IP:':<25} {src_ip:<20} | {src_ip_readable}")
    print(f"  {'Destination IP:':<25} {dst_ip:<20} | {dst_ip_readable}")

    payload = hex_data[header_length_bytes * 2:]
    
    # Route to transport layer based on protocol
    protocol_int = int(protocol, 16)
    if protocol_int == 1:  # ICMP
        parse_icmp_header(payload)
    elif protocol_int == 6:  # TCP
        parse_tcp_header(payload)
    elif protocol_int == 17:  # UDP
        parse_udp_header(payload)
    else:
        print(f"  Unknown protocol: {protocol_int}")


def parse_icmp_header(hex_data):
    icmp_type = hex_data[0:2]
    code = hex_data[2:4]
    checksum = hex_data[4:8]
    payload = hex_data[8:]
    
    print(f"ICMP Header:")
    print(f"  {'Type:':<25} {icmp_type:<20} | {int(icmp_type, 16)}")
    print(f"  {'Code:':<25} {code:<20} | {int(code, 16)}")
    print(f"  {'Checksum:':<25} {checksum:<20} | {int(checksum, 16)}")
    print(f"  {'Payload (hex):':<25} {payload}")


def parse_tcp_header(hex_data):
    src_port = hex_data[0:4]
    dst_port = hex_data[4:8]
    seq_num = hex_data[8:16]
    ack_num = hex_data[16:24]
    
    data_offset_flags = hex_data[24:28]
    data_offset = int(data_offset_flags[0], 16)
    header_length_bytes = data_offset * 4
    
    # Parse flags from the last 12 bits
    flags_hex = data_offset_flags[1:4]
    flags_int = int(flags_hex, 16)
    flags_binary = bin(flags_int)[2:].zfill(12)
    
    reserved = int(flags_binary[0:3], 2)
    ns = int(flags_binary[3])
    cwr = int(flags_binary[4])
    ece = int(flags_binary[5])
    urg = int(flags_binary[6])
    ack = int(flags_binary[7])
    psh = int(flags_binary[8])
    rst = int(flags_binary[9])
    syn = int(flags_binary[10])
    fin = int(flags_binary[11])
    
    window_size = hex_data[28:32]
    checksum = hex_data[32:36]
    urgent_ptr = hex_data[36:40]
    payload = hex_data[header_length_bytes * 2:]
    
    print(f"TCP Header:")
    print(f"  {'Source Port:':<25} {src_port:<20} | {int(src_port, 16)}")
    print(f"  {'Destination Port:':<25} {dst_port:<20} | {int(dst_port, 16)}")
    print(f"  {'Sequence Number:':<25} {seq_num:<20} | {int(seq_num, 16)}")
    print(f"  {'Acknowledgment Number:':<25} {ack_num:<20} | {int(ack_num, 16)}")
    print(f"  {'Data Offset:':<25} {data_offset:<20} | {header_length_bytes} bytes")
    print(f"  {'Reserved:':<25} {hex(reserved):<20} | {reserved}")
    print(f"  {'Flags:':<25} {data_offset_flags[1:4]:<20} | {flags_int}")
    print(f"    {'NS:':<23} {ns}")
    print(f"    {'CWR:':<23} {cwr}")
    print(f"    {'ECE:':<23} {ece}")
    print(f"    {'URG:':<23} {urg}")
    print(f"    {'ACK:':<23} {ack}")
    print(f"    {'PSH:':<23} {psh}")
    print(f"    {'RST:':<23} {rst}")
    print(f"    {'SYN:':<23} {syn}")
    print(f"    {'FIN:':<23} {fin}")
    print(f"  {'Window Size:':<25} {window_size:<20} | {int(window_size, 16)}")
    print(f"  {'Checksum:':<25} {checksum:<20} | {int(checksum, 16)}")
    print(f"  {'Urgent Pointer:':<25} {urgent_ptr:<20} | {int(urgent_ptr, 16)}")
    print(f"  {'Payload (hex):':<25} {payload}")


def parse_udp_header(hex_data):
    src_port = hex_data[0:4]
    dst_port = hex_data[4:8]
    length = hex_data[8:12]
    checksum = hex_data[12:16]
    payload = hex_data[16:]
    
    print(f"UDP Header:")
    print(f"  {'Source Port:':<25} {src_port:<20} | {int(src_port, 16)}")
    print(f"  {'Destination Port:':<25} {dst_port:<20} | {int(dst_port, 16)}")
    print(f"  {'Length:':<25} {length:<20} | {int(length, 16)}")
    print(f"  {'Checksum:':<25} {checksum:<20} | {int(checksum, 16)}")
    print(f"  {'Payload (hex):':<25} {payload}")
    
    # Check if it's DNS (port 53)
    if int(dst_port, 16) == 53 or int(src_port, 16) == 53:
        parse_dns_header(payload)


def parse_ipv6_header(hex_data):
    version_class_flow = hex_data[0:8]
    version = int(version_class_flow[0], 16)
    
    payload_length = hex_data[8:12]
    next_header = hex_data[12:14]
    hop_limit = hex_data[14:16]
    src_ip = hex_data[16:48]
    dst_ip = hex_data[48:80]
    
    # Format IPv6 addresses
    src_ip_readable = ':'.join(src_ip[i:i+4] for i in range(0, 32, 4))
    dst_ip_readable = ':'.join(dst_ip[i:i+4] for i in range(0, 32, 4))
    
    print(f"IPv6 Header:")
    print(f"  {'Version:':<25} {version:<20} | {version}")
    print(f"  {'Payload Length:':<25} {payload_length:<20} | {int(payload_length, 16)}")
    print(f"  {'Next Header:':<25} {next_header:<20} | {int(next_header, 16)}")
    print(f"  {'Hop Limit:':<25} {hop_limit:<20} | {int(hop_limit, 16)}")
    print(f"  {'Source IP:':<25} {src_ip_readable}")
    print(f"  {'Destination IP:':<25} {dst_ip_readable}")
    
    payload = hex_data[80:]
    
    # Route based on next header
    next_header_int = int(next_header, 16)
    if next_header_int == 58:  # ICMPv6
        parse_icmpv6_header(payload)
    elif next_header_int == 6:  # TCP
        parse_tcp_header(payload)
    elif next_header_int == 17:  # UDP
        parse_udp_header(payload)
    else:
        print(f"  Unknown next header: {next_header_int}")


def parse_icmpv6_header(hex_data):
    icmpv6_type = hex_data[0:2]
    code = hex_data[2:4]
    checksum = hex_data[4:8]
    payload = hex_data[8:]
    
    print(f"ICMPv6 Header:")
    print(f"  {'Type:':<25} {icmpv6_type:<20} | {int(icmpv6_type, 16)}")
    print(f"  {'Code:':<25} {code:<20} | {int(code, 16)}")
    print(f"  {'Checksum:':<25} {checksum:<20} | {int(checksum, 16)}")
    print(f"  {'Payload (hex):':<25} {payload}")


def parse_dns_header(hex_data):
    transaction_id = hex_data[0:4]
    flags = hex_data[4:8]
    questions = hex_data[8:12]
    answer_rrs = hex_data[12:16]
    authority_rrs = hex_data[16:20]
    additional_rrs = hex_data[20:24]
    
    print(f"DNS Header:")
    print(f"  {'Transaction ID:':<25} {transaction_id:<20} | {int(transaction_id, 16)}")
    print(f"  {'Flags:':<25} {flags:<20} | {int(flags, 16)}")
    print(f"  {'Questions:':<25} {questions:<20} | {int(questions, 16)}")
    print(f"  {'Answer RRs:':<25} {answer_rrs:<20} | {int(answer_rrs, 16)}")
    print(f"  {'Authority RRs:':<25} {authority_rrs:<20} | {int(authority_rrs, 16)}")
    print(f"  {'Additional RRs:':<25} {additional_rrs:<20} | {int(additional_rrs, 16)}")