"""Exact v10.12 recipe; reuse only transformations whose native anchors match.

The provider and personal-settings originals are byte-identical to v10.2.
Session, frontend and startup GUI have different official originals. Their
surrounding native changes are retained, never replaced with v10.2 files.
"""
import personal_recipe_102 as base
import rate_recipe_102 as rate
from multi_core_patch import PatchSpec
from core_patch import require

REFERENCES = {
    base.previous.SESSION: ('f6e7858a0f63aeea4c3a291957096d9a52c83363', '76cdda3fef5e8a288e03fece522213d6431cbaebc67b3d4924a963f44f32fc43'),
    base.previous.PROVIDER: ('b376938e687ba86832d88a0e6c9bda2d8ed39e12', 'd93b46566af0759705f4f2a4b9d69d16b3e3d3a71c25429d583d773db9c7e4cb'),
    base.previous.FRONTEND: ('99c8ef0e08c5d6f41a9d3dff23f1d0f06ef9da0a', '8471dfe45730d17a54a41c0a5ad99d2d328a8ba7b32af943c501fe0988b93829'),
    base.previous.GUI: ('a5b02cee18cbdba2cdfac55cd8148fca6067e33b', '4e7617be5deac1ac03b74d80e143c02e5a0b00e5488fd629ccc9455276af5840'),
    base.PERSONAL: ('e9320b867ac73eb04cc0be9318632c737c8af805', '8d8dd84b5b12e21577bf8a41ad68f56b1061f613fdbe7f3b04101ab3b57b88fd'),
}


def recipe(rescue, epoch):
    specs = base.recipe(rescue, epoch)
    require({spec.path for spec in specs} == set(REFERENCES), 'Recette 10.12 incomplète.')
    # No bypass of original-file verification: both the top-level spec and
    # the nested GUI spec verify the exact v10.12 Git blob and SHA-256.
    rebound = [PatchSpec(spec.path, *REFERENCES[spec.path], spec.transform) for spec in specs]
    return rate.with_rate_limit(rebound, rescue, epoch)
