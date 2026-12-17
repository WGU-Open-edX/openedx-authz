Learner Certificates
####################

This applet owns the permissions for viewing and managing learner certificates in the Instructor Dashboard: the certificate records, the generation history, the certificate actions (generation, exceptions and invalidations), and the setting that lets learners generate their own certificates. Studio certificate configuration keeps its own permissions in the ``course_authoring`` applet. This applet adds its permissions to the ``course_admin`` and ``course_staff`` roles through role extensions. It also adds the two view permissions to the hidden ``course_data_researcher`` role, matching the legacy data researcher access to issued certificates. ``constants.py`` contains its permission objects.

The applet is an internal package, so clients import these constants from ``openedx_authz.authz``. The existing ``openedx_authz.constants.permissions`` path remains a compatibility export.
