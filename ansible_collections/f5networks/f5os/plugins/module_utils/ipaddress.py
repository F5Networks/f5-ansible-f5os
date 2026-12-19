# -*- coding: utf-8 -*-
#
# Copyright (c) 2022 F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import socket

from ipaddress import ip_interface, ip_network


def validate_ip_address(address):
    """Return True if ``address`` is a dotted-quad IPv4 address.

    Uses ``socket.inet_aton`` and then requires exactly three dots, which
    rejects the short forms ``inet_aton`` accepts (for example ``1`` or
    ``1.2.3``). A prefix length such as ``/24`` is not accepted.
    """
    try:
        socket.inet_aton(address)
    except socket.error:
        return False
    return address.count(".") == 3


def validate_ip_v6_address(address):
    """Return True if ``address`` is a valid IPv6 address.

    A prefix length such as ``/64`` is not accepted.
    """
    try:
        socket.inet_pton(socket.AF_INET6, address)
    except socket.error:
        return False
    return True


def is_valid_ip(addr, type='all'):
    """Return True if ``addr`` is a valid IP address of the given family.

    :param addr: address to check, without a prefix length.
    :param type: ``'all'`` (default) accepts IPv4 or IPv6, ``'ipv4'`` accepts
        only IPv4, and ``'ipv6'`` accepts only IPv6. Any other value returns False.
    """
    if type in ['all', 'ipv4']:
        if validate_ip_address(addr):
            return True
    if type in ['all', 'ipv6']:
        if validate_ip_v6_address(addr):
            return True
    return False


def is_valid_ip_network(address):
    """Return True if ``address`` is a valid network in CIDR notation.

    Host bits must be zero, so ``192.168.1.0/24`` is valid and
    ``192.168.1.23/24`` is not.
    """
    try:
        ip_network(u'{0}'.format(address))
        return True
    except ValueError:
        return False


def is_valid_ip_interface(address):
    """Return True if ``address`` is a valid IP interface in CIDR notation.

    Host bits may be set, so both ``192.168.1.23/24`` and ``192.168.1.23/32``
    are valid.
    """
    try:
        ip_interface(u'{0}'.format(address))
        return True
    except ValueError:
        return False
