/*
  Copyright (C) 2010-2023 Free Software Foundation, Inc.

  This file is part of GNU Inetutils.

  GNU Inetutils is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 3 of the License, or (at
  your option) any later version.

  GNU Inetutils is distributed in the hope that it will be useful, but
  WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
  General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program.  If not, see `http://www.gnu.org/licenses/'. */

/* Written by Simon Josefsson.  */

#include <config.h>

/* This is a Linux specific reader that uses /proc. */

#include "reader.h"

#include <string.h>		/* strchr */
#include <stdio.h>		/* fopen, getline */
#include <stdlib.h>		/* strtoul */
#include <limits.h>		/* ULONG_MAX */
#include <errno.h>		/* errno */

#include "error.h"		/* error */

#define PROCNET_ARP_HEADER						\
  "IP address       HW type     Flags       HW address            Mask     Device\n"

/* Parse a string like this:
 *
 * "192.168.1.21     0x1         0x6         00:12:3f:cb:af:d2     *        eth1\n"
 *
 * This function modify the input string to add \0 at the end of each
 * field.  It put the IP address pointer in IPPTR, the hardware
 * address pointer in HWADDR, the netmask pointer in NETMASK and the
 * interface name in IFACE.  The type and flags are parsed and the
 * interpreted value is returned.  Returns 0 on success, or -1 on
 * parse errors.
 */
static int
procnetarp_extract_line (char *line,
			 char **ipptr,
			 int *type,
			 int *flags,
			 char **hwaddr, char **netmask, char **iface)
{
  size_t i, n;
  char *endptr;
  unsigned long int ul;

  /* Read IP */
  if (!*line)
    return -1;
  *ipptr = line;
  while (strchr ("0123456789.", *line) != NULL)
    line++;
  if (!*line)
    return -1;
  *line++ = '\0';

  /* Read type */
  ul = strtoul (line, &endptr, 16);
  if (ul == ULONG_MAX)
    return -1;
  *type = ul;
  line = endptr;

  /* Read flags */
  ul = strtoul (line, &endptr, 16);
  if (ul == ULONG_MAX)
    return -1;
  *flags = ul;
  line = endptr;

  /* Skip whitespace */
  while (*line == ' ')
    line++;
  if (!*line)
    return -1;

  /* Read hardware address */
  *hwaddr = line;
  while (*line && *line != ' ')
    line++;
  if (!*line)
    return -1;
  *line++ = '\0';

  /* Skip whitespace */
  while (*line == ' ')
    line++;
  if (!*line)
    return -1;

  /* Read netmask */
  *netmask = line;
  while (*line && *line != ' ')
    line++;
  if (!*line)
    return -1;
  *line++ = '\0';

  /* Skip whitespace */
  while (*line == ' ')
    line++;
  if (!*line)
    return -1;

  /* Read interface */
  *iface = line;
  while (*line && *line != ' ' && *line != '\n')
    line++;
  if (!*line)
    return -1;
  *line++ = '\0';

  return 0;
}

struct arpcache *
arpcache_read (void)
{
  FILE *fh;
  size_t linenr = 1;
  ssize_t read;
  char *lineptr = NULL;
  size_t n = 0;
  struct arpcache *ret_ac = NULL, *last_ac = NULL;

  fh = fopen (PATH_PROCNET_ARP, "r");
  if (fh == NULL)
    error (EXIT_FAILURE, errno, "%s", PATH_PROCNET_ARP);

  read = getline (&lineptr, &n, fh);
  if (read == -1)
    error (EXIT_FAILURE, errno, "%s", PATH_PROCNET_ARP);
  if (strcmp (PROCNET_ARP_HEADER, lineptr) != 0)
    error (EXIT_FAILURE, 0, "%s: unrecognized header", PATH_PROCNET_ARP);

  while ((read = getline (&lineptr, &n, fh)) != -1)
    {
      struct arpcache *tmp_ac;
      char *ipptr;
      int type;
      int flags;
      char *hwaddr;
      char *netmask;
      char *iface;

      linenr++;

      if (procnetarp_extract_line (lineptr, &ipptr, &type, &flags,
				   &hwaddr, &netmask, &iface) == -1)
	error (EXIT_FAILURE, 0, "%s: cannot parse line %d: %s",
	       PATH_PROCNET_ARP, linenr, lineptr);

      tmp_ac = malloc (sizeof (*tmp_ac));
      if (tmp_ac == NULL)
	error (EXIT_FAILURE, errno, "malloc");

      tmp_ac->ip = strdup (ipptr);
      if (tmp_ac->ip == NULL)
	error (EXIT_FAILURE, errno, "strdup");
      tmp_ac->type = type;
      tmp_ac->flags = flags;
      tmp_ac->hwaddr = strdup (hwaddr);
      if (tmp_ac->hwaddr == NULL)
	error (EXIT_FAILURE, errno, "strdup");
      tmp_ac->netmask = strdup (netmask);
      if (tmp_ac->netmask == NULL)
	error (EXIT_FAILURE, errno, "strdup");
      tmp_ac->iface = strdup (iface);
      if (tmp_ac->iface == NULL)
	error (EXIT_FAILURE, errno, "strdup");
      tmp_ac->next = NULL;

      if (last_ac == NULL)
	last_ac = ret_ac = tmp_ac;
      else
	{
	  last_ac->next = tmp_ac;
	  last_ac = tmp_ac;
	}
    }

  free (lineptr);
  fclose (fh);

  return ret_ac;
}
