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

#include "reader.h"

#include <stdlib.h>		/* NULL, free */

void
arpcache_free (struct arpcache *ac)
{
  struct arpcache *tmp = ac, *p;

  while ((p = tmp) != NULL)
    {
      tmp = p->next;

      free (p->ip);
      free (p->hwaddr);
      free (p->netmask);
      free (p->iface);
      free (p);
    }
}
