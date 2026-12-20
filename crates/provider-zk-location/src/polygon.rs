//! Deterministic polygon validation, fixed-point quantization and ear-clipping
//! triangulation.
//!
//! Everything the ZK circuit reasons about is computed here, in plain integer
//! arithmetic, so the prover and the verifier agree bit-for-bit:
//!
//! 1. [`quantize_polygon`] projects the WGS84 polygon onto a local planar grid
//!    (equirectangular, centred on the polygon centroid) and rounds every
//!    vertex to an integer grid unit (`1 / coordinate_scale` metres; the
//!    default scale of 100 is centimetres).
//! 2. The quantized polygon is validated: it must be simple (no duplicate
//!    vertices, no crossing or overlapping edges), non-degenerate (non-zero
//!    area), and have at most [`MAX_POLYGON_VERTICES`] vertices.
//! 3. [`triangulate`] ear-clips the validated polygon into `n - 2` strictly
//!    counter-clockwise, non-degenerate triangles. The result depends only on
//!    the vertex order, so prover and verifier derive the **same** triangle
//!    table.
//!
//! The circuit's membership predicate is "the point lies inside (or on) at
//! least one triangle of the triangulation". A point exactly on an edge or at
//! a vertex is therefore classified as **inside** (the same policy as the
//! circuit's `>= 0` edge tests).

use kairotopos_core::types::GeoPoint;

/// Number of bits used for quantized grid coordinates inside the circuit.
///
/// `2^32` grid units at the default centimetre scale spans about 42,900 km,
/// which covers any geofence, while keeping the cross-product range checks
/// small. A polygon whose quantized extent does not fit is rejected.
pub const COORDINATE_BITS: u32 = 32;

/// Number of triangle slots in the fixed-size circuit (a power of two so the
/// prover can select one slot with a 6-bit index).
pub const TRIANGLE_SLOTS: usize = 64;

/// Hard cap on the number of polygon vertices supported by the circuit.
pub const MAX_POLYGON_VERTICES: usize = 64;

/// Largest grid coordinate representable in the circuit (`2^32 - 1`).
pub const MAX_GRID_COORDINATE: i64 = (1_i64 << COORDINATE_BITS) - 1;

/// Largest supported quantization scale (grid units per metre).
///
/// At `1_000_000` (micrometre grid) the 32-bit coordinate range still spans
/// ~4.3 km; coarser scales span proportionally more. Polygon-specific range
/// checks in [`quantize_polygon`] reject anything that does not fit.
pub const MAX_COORDINATE_SCALE: u32 = 1_000_000;

/// Metres per degree of latitude used by the local equirectangular projection.
const METRES_PER_DEGREE: f64 = 111_320.0;

/// A point in the quantized local planar grid.
///
/// The unit is `1 / coordinate_scale` metres (centimetres at the default scale
/// of 100). Values are `i64` here because witness points may fall outside the
/// polygon's bounding box before they are rejected; only values in
/// `[0, 2^32)` can enter the circuit ([`GridPoint::in_circuit_range`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GridPoint {
    pub x: i64,
    pub y: i64,
}

impl GridPoint {
    /// Whether both coordinates fit in the circuit's 32-bit unsigned range.
    pub fn in_circuit_range(&self) -> bool {
        (0..=MAX_GRID_COORDINATE).contains(&self.x) && (0..=MAX_GRID_COORDINATE).contains(&self.y)
    }
}

/// Why a polygon (or witness point) was rejected.
///
/// Every variant is a **fail-closed** rejection: the provider maps it to
/// `confidence = 0.0` and refuses to produce a proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolygonError {
    /// Fewer than three vertices.
    TooFewVertices { count: usize },
    /// More vertices than the configured (or circuit) cap.
    TooManyVertices { count: usize, max: usize },
    /// A vertex coordinate is NaN or infinite.
    NonFiniteCoordinate { index: usize },
    /// A vertex is outside WGS84 bounds (`lat ∈ [-90, 90]`, `lon ∈ [-180, 180]`).
    OutOfBounds { index: usize },
    /// The configured `coordinate_scale` is zero.
    InvalidScale,
    /// The equirectangular projection is degenerate (polygon centred on a
    /// pole), so distinct longitudes collapse.
    ProjectionDegenerate,
    /// A quantized vertex does not fit in the circuit's 32-bit coordinate
    /// range (polygon too large for the configured scale).
    CoordinateOverflow { index: usize },
    /// Two vertices quantize to the same grid point.
    DuplicateVertex { first: usize, second: usize },
    /// Two polygon edges cross, touch, or overlap.
    SelfIntersecting,
    /// The polygon has zero area (all vertices collinear).
    Degenerate,
    /// Ear clipping could not find a valid ear; the input is not a valid
    /// simple polygon or the triangulation invariants were violated.
    TriangulationFailed,
}

impl std::fmt::Display for PolygonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooFewVertices { count } => {
                write!(f, "polygon needs at least 3 vertices, got {count}")
            }
            Self::TooManyVertices { count, max } => {
                write!(
                    f,
                    "polygon has {count} vertices, exceeding the cap of {max}"
                )
            }
            Self::NonFiniteCoordinate { index } => {
                write!(f, "vertex {index} has a non-finite coordinate")
            }
            Self::OutOfBounds { index } => {
                write!(f, "vertex {index} is outside WGS84 bounds")
            }
            Self::InvalidScale => write!(f, "coordinate_scale must be greater than zero"),
            Self::ProjectionDegenerate => {
                write!(f, "polygon is too close to a pole for the local projection")
            }
            Self::CoordinateOverflow { index } => write!(
                f,
                "vertex {index} does not fit the 32-bit quantized coordinate range"
            ),
            Self::DuplicateVertex { first, second } => {
                write!(
                    f,
                    "vertices {first} and {second} quantize to the same grid point"
                )
            }
            Self::SelfIntersecting => {
                write!(f, "polygon is not simple (edges cross, touch or overlap)")
            }
            Self::Degenerate => write!(f, "polygon has zero area"),
            Self::TriangulationFailed => write!(f, "polygon could not be triangulated"),
        }
    }
}

impl std::error::Error for PolygonError {}

/// The local planar frame shared by the polygon and the witness point.
///
/// The frame is derived from the polygon alone (centroid + quantized bounding
/// box), so the verifier reconstructs it identically from the same vertices.
/// It is *not* secret: it reveals only the polygon's centre and extent.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GridFrame {
    lat0: f64,
    lon0: f64,
    cos_lat0: f64,
    scale: f64,
    min_x: i64,
    min_y: i64,
}

impl GridFrame {
    /// Quantize a WGS84 point into the frame's integer grid.
    ///
    /// Returns `None` for non-finite or out-of-WGS84 input. The result may
    /// lie outside `[0, 2^32)` (the caller checks
    /// [`GridPoint::in_circuit_range`]); an inside point always fits.
    pub fn quantize(&self, point: &GeoPoint) -> Option<GridPoint> {
        if !point.latitude.is_finite() || !point.longitude.is_finite() {
            return None;
        }
        if !(-90.0..=90.0).contains(&point.latitude) || !(-180.0..=180.0).contains(&point.longitude)
        {
            return None;
        }
        let x = ((point.longitude - self.lon0) * self.cos_lat0 * METRES_PER_DEGREE * self.scale)
            .round();
        let y = ((point.latitude - self.lat0) * METRES_PER_DEGREE * self.scale).round();
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        // Guard the f64 -> i64 cast against saturation for absurd inputs.
        if x.abs() > 4.0e18 || y.abs() > 4.0e18 {
            return None;
        }
        Some(GridPoint {
            x: x as i64 - self.min_x,
            y: y as i64 - self.min_y,
        })
    }
}

/// A validated polygon in the quantized local grid: its vertices (normalized
/// to counter-clockwise order) and their deterministic triangulation.
#[derive(Debug, Clone, PartialEq)]
pub struct QuantizedPolygon {
    /// The projection frame used to quantize the polygon and witness point.
    pub frame: GridFrame,
    /// Vertices in counter-clockwise order, all in `[0, 2^32)`.
    pub vertices: Vec<GridPoint>,
    /// `n - 2` counter-clockwise, non-degenerate triangles covering the polygon.
    pub triangles: Vec<[GridPoint; 3]>,
}

impl QuantizedPolygon {
    /// Quantize a WGS84 point into this polygon's grid (may be out of range).
    pub fn quantize(&self, point: &GeoPoint) -> Option<GridPoint> {
        self.frame.quantize(point)
    }

    /// Membership test used by the circuit: is `point` inside or on the
    /// boundary of at least one triangle of the triangulation?
    ///
    /// `point` is a grid point in this polygon's frame. It does **not** need
    /// to be in `[0, 2^32)` for this pure test.
    pub fn contains_grid(&self, point: GridPoint) -> bool {
        self.triangles
            .iter()
            .any(|tri| point_in_triangle(point, tri[0], tri[1], tri[2]))
    }

    /// Quantize `point` and test membership with the circuit's predicate.
    ///
    /// A point outside the grid range can never be inside the polygon, so it
    /// reports `false`.
    pub fn contains(&self, point: &GeoPoint) -> bool {
        match self.frame.quantize(point) {
            Some(grid) => grid.in_circuit_range() && self.contains_grid(grid),
            None => false,
        }
    }

    /// The triangle table padded to [`TRIANGLE_SLOTS`] slots (unused slots
    /// repeat the last real triangle) as `[ax, ay, bx, by, cx, cy]` integer
    /// coordinates.
    ///
    /// This is the exact public-input layout consumed by the circuit.
    pub fn padded_triangle_table(&self) -> Result<[[u32; 6]; TRIANGLE_SLOTS], PolygonError> {
        if self.triangles.is_empty() || self.triangles.len() > TRIANGLE_SLOTS {
            return Err(PolygonError::TriangulationFailed);
        }
        let mut table = [[0_u32; 6]; TRIANGLE_SLOTS];
        for (slot, row) in table.iter_mut().enumerate() {
            let tri = &self.triangles[slot.min(self.triangles.len() - 1)];
            let coords = [tri[0].x, tri[0].y, tri[1].x, tri[1].y, tri[2].x, tri[2].y];
            for (k, coord) in coords.into_iter().enumerate() {
                row[k] = u32::try_from(coord)
                    .map_err(|_| PolygonError::CoordinateOverflow { index: slot })?;
            }
        }
        Ok(table)
    }
}

/// Twice the signed area of the polygon (shoelace formula). Positive for
/// counter-clockwise vertex order.
pub fn signed_area2(vertices: &[GridPoint]) -> i128 {
    let n = vertices.len();
    if n < 3 {
        return 0;
    }
    let mut area: i128 = 0;
    for i in 0..n {
        let a = vertices[i];
        let b = vertices[(i + 1) % n];
        area += i128::from(a.x) * i128::from(b.y) - i128::from(b.x) * i128::from(a.y);
    }
    area
}

/// Signed cross product `(U - O) × (V - O)` in exact integer arithmetic.
///
/// Positive when `O → U → V` turns counter-clockwise.
pub fn cross(o: GridPoint, u: GridPoint, v: GridPoint) -> i128 {
    let ux = i128::from(u.x) - i128::from(o.x);
    let uy = i128::from(u.y) - i128::from(o.y);
    let vx = i128::from(v.x) - i128::from(o.x);
    let vy = i128::from(v.y) - i128::from(o.y);
    ux * vy - uy * vx
}

/// Whether `p` lies inside or on the boundary of the triangle `(a, b, c)`.
///
/// Orientation-agnostic (all three edge cross products must share a sign,
/// zeros allowed), so points on edges and vertices count as **inside**.
/// Degenerate (zero-area) triangles never contain a point.
pub fn point_in_triangle(p: GridPoint, a: GridPoint, b: GridPoint, c: GridPoint) -> bool {
    if cross(a, b, c) == 0 {
        return false;
    }
    let d1 = cross(a, b, p);
    let d2 = cross(b, c, p);
    let d3 = cross(c, a, p);
    let has_neg = d1 < 0 || d2 < 0 || d3 < 0;
    let has_pos = d1 > 0 || d2 > 0 || d3 > 0;
    !(has_neg && has_pos)
}

/// Quantize and validate a WGS84 polygon, then triangulate it.
///
/// `max_vertices` is the configured cap; it is clamped to
/// [`MAX_POLYGON_VERTICES`]. The result is fully deterministic and depends
/// only on the polygon, the scale and the cap.
pub fn quantize_polygon(
    polygon: &[GeoPoint],
    scale: u32,
    max_vertices: usize,
) -> Result<QuantizedPolygon, PolygonError> {
    if scale == 0 {
        return Err(PolygonError::InvalidScale);
    }
    let cap = max_vertices.min(MAX_POLYGON_VERTICES);
    if polygon.len() < 3 {
        return Err(PolygonError::TooFewVertices {
            count: polygon.len(),
        });
    }
    if polygon.len() > cap {
        return Err(PolygonError::TooManyVertices {
            count: polygon.len(),
            max: cap,
        });
    }

    // 1. Structural sanity of the raw WGS84 vertices.
    let mut lat_sum = 0.0_f64;
    let mut lon_sum = 0.0_f64;
    for (index, p) in polygon.iter().enumerate() {
        if !p.latitude.is_finite() || !p.longitude.is_finite() {
            return Err(PolygonError::NonFiniteCoordinate { index });
        }
        if !(-90.0..=90.0).contains(&p.latitude) || !(-180.0..=180.0).contains(&p.longitude) {
            return Err(PolygonError::OutOfBounds { index });
        }
        lat_sum += p.latitude;
        lon_sum += p.longitude;
    }

    // 2. Equirectangular projection centred on the polygon centroid.
    let count = polygon.len() as f64;
    let lat0 = lat_sum / count;
    let lon0 = lon_sum / count;
    let cos_lat0 = lat0.to_radians().cos();
    if !cos_lat0.is_finite() || cos_lat0.abs() < 1.0e-6 {
        return Err(PolygonError::ProjectionDegenerate);
    }
    let scale_f = f64::from(scale);
    let mut projected: Vec<(i64, i64)> = Vec::with_capacity(polygon.len());
    for (index, p) in polygon.iter().enumerate() {
        let x = ((p.longitude - lon0) * cos_lat0 * METRES_PER_DEGREE * scale_f).round();
        let y = ((p.latitude - lat0) * METRES_PER_DEGREE * scale_f).round();
        if !x.is_finite() || !y.is_finite() || x.abs() > 4.0e18 || y.abs() > 4.0e18 {
            return Err(PolygonError::CoordinateOverflow { index });
        }
        projected.push((x as i64, y as i64));
    }
    let min_x = projected.iter().map(|p| p.0).min().unwrap_or(0);
    let min_y = projected.iter().map(|p| p.1).min().unwrap_or(0);
    let mut vertices = Vec::with_capacity(polygon.len());
    for (index, (x, y)) in projected.into_iter().enumerate() {
        let gx = x - min_x;
        let gy = y - min_y;
        if !(0..=MAX_GRID_COORDINATE).contains(&gx) || !(0..=MAX_GRID_COORDINATE).contains(&gy) {
            return Err(PolygonError::CoordinateOverflow { index });
        }
        vertices.push(GridPoint { x: gx, y: gy });
    }

    // 3. Validate simplicity / non-degeneracy on the quantized grid (the exact
    //    geometry the circuit sees), then triangulate deterministically.
    let triangles = triangulate(&vertices)?;

    let frame = GridFrame {
        lat0,
        lon0,
        cos_lat0,
        scale: scale_f,
        min_x,
        min_y,
    };
    Ok(QuantizedPolygon {
        frame,
        vertices,
        triangles,
    })
}

/// Validate a quantized polygon and ear-clip it into `n - 2` triangles.
///
/// The input vertices may be given clockwise or counter-clockwise; the output
/// triangles are always counter-clockwise. Collinear consecutive vertices are
/// allowed (they are skipped while choosing ears, not treated as degenerate
/// ears). The function fails closed with a [`PolygonError`] for duplicate
/// vertices, crossing/touching/overlapping edges, zero area, more than
/// [`MAX_POLYGON_VERTICES`] vertices, or if no ear can be found.
pub fn triangulate(vertices: &[GridPoint]) -> Result<Vec<[GridPoint; 3]>, PolygonError> {
    let n = vertices.len();
    if n < 3 {
        return Err(PolygonError::TooFewVertices { count: n });
    }
    if n > MAX_POLYGON_VERTICES {
        return Err(PolygonError::TooManyVertices {
            count: n,
            max: MAX_POLYGON_VERTICES,
        });
    }

    // Duplicate vertices (any pair) make the boundary non-simple.
    for i in 0..n {
        for j in (i + 1)..n {
            if vertices[i] == vertices[j] {
                return Err(PolygonError::DuplicateVertex {
                    first: i,
                    second: j,
                });
            }
        }
    }

    // All vertices collinear ⇒ zero-area polygon. Report it as `Degenerate`
    // before the intersection check (the closing edge of an all-collinear
    // chain necessarily retraces the others, which would otherwise surface as
    // `SelfIntersecting`).
    let first = vertices[0];
    let second = vertices[1];
    if vertices
        .iter()
        .all(|&vertex| cross(first, second, vertex) == 0)
    {
        return Err(PolygonError::Degenerate);
    }

    check_self_intersection(vertices)?;

    let area2 = signed_area2(vertices);
    if area2 == 0 {
        return Err(PolygonError::Degenerate);
    }

    // Normalize to counter-clockwise order so every ear is positively oriented.
    let mut poly: Vec<GridPoint> = vertices.to_vec();
    if area2 < 0 {
        poly.reverse();
    }

    let mut triangles: Vec<[GridPoint; 3]> = Vec::with_capacity(n - 2);
    while poly.len() > 3 {
        let len = poly.len();
        let mut ear_index = None;
        for i in 0..len {
            if is_ear(&poly, i) {
                ear_index = Some(i);
                break;
            }
        }
        let Some(i) = ear_index else {
            return Err(PolygonError::TriangulationFailed);
        };
        let prev = poly[(i + len - 1) % len];
        let cur = poly[i];
        let next = poly[(i + 1) % len];
        triangles.push([prev, cur, next]);
        poly.remove(i);
    }
    if cross(poly[0], poly[1], poly[2]) <= 0 {
        return Err(PolygonError::TriangulationFailed);
    }
    triangles.push([poly[0], poly[1], poly[2]]);

    if triangles.len() != n - 2 {
        return Err(PolygonError::TriangulationFailed);
    }
    Ok(triangles)
}

/// Whether vertex `i` of `poly` (counter-clockwise, simple) is an ear.
fn is_ear(poly: &[GridPoint], i: usize) -> bool {
    let len = poly.len();
    let prev = poly[(i + len - 1) % len];
    let cur = poly[i];
    let next = poly[(i + 1) % len];

    // Strictly convex only: reflex and collinear vertices are never ears.
    if cross(prev, cur, next) <= 0 {
        return false;
    }

    // The closed ear triangle must contain no other polygon vertex (a vertex
    // on the ear's boundary / diagonal would make the diagonal invalid).
    for (j, &v) in poly.iter().enumerate() {
        if j == i || j == (i + len - 1) % len || j == (i + 1) % len {
            continue;
        }
        if point_in_triangle(v, prev, cur, next) {
            return false;
        }
    }
    true
}

/// Reject any pair of non-adjacent edges that intersect (including touching),
/// and any adjacent pair that doubles back over itself (180° reversal).
fn check_self_intersection(vertices: &[GridPoint]) -> Result<(), PolygonError> {
    let n = vertices.len();
    for i in 0..n {
        let a = vertices[i];
        let b = vertices[(i + 1) % n];
        // Adjacent edge `(b, c)` shares `b`; it overlaps `(a, b)` iff it folds
        // back along the same line (same ray from `b`).
        let c = vertices[(i + 2) % n];
        if cross(a, b, c) == 0 && dot_from(b, a, c) > 0 {
            return Err(PolygonError::SelfIntersecting);
        }
        for j in (i + 2)..n {
            if i == 0 && j == n - 1 {
                continue; // edge (n-1, 0) is adjacent to edge (0, 1)
            }
            let c2 = vertices[j];
            let d2 = vertices[(j + 1) % n];
            if segments_intersect(a, b, c2, d2) {
                return Err(PolygonError::SelfIntersecting);
            }
        }
    }
    Ok(())
}

/// Dot product of `(a - o)` and `(b - o)`; only the sign is used in practice.
fn dot_from(o: GridPoint, a: GridPoint, b: GridPoint) -> i128 {
    let ax = i128::from(a.x) - i128::from(o.x);
    let ay = i128::from(a.y) - i128::from(o.y);
    let bx = i128::from(b.x) - i128::from(o.x);
    let by = i128::from(b.y) - i128::from(o.y);
    ax * bx + ay * by
}

/// Whether segments `ab` and `cd` intersect at all (proper crossing, endpoint
/// touching, or collinear overlap).
fn segments_intersect(a: GridPoint, b: GridPoint, c: GridPoint, d: GridPoint) -> bool {
    let o1 = cross(a, b, c);
    let o2 = cross(a, b, d);
    let o3 = cross(c, d, a);
    let o4 = cross(c, d, b);

    // Proper crossing: the endpoints of each segment lie on opposite sides.
    if ((o1 > 0 && o2 < 0) || (o1 < 0 && o2 > 0)) && ((o3 > 0 && o4 < 0) || (o3 < 0 && o4 > 0)) {
        return true;
    }

    // Collinear / endpoint touching cases.
    (o1 == 0 && on_segment(a, b, c))
        || (o2 == 0 && on_segment(a, b, d))
        || (o3 == 0 && on_segment(c, d, a))
        || (o4 == 0 && on_segment(c, d, b))
}

/// Whether `p` (already known to be collinear with `a`, `b`) lies within the
/// axis-aligned bounding box of segment `ab`.
fn on_segment(a: GridPoint, b: GridPoint, p: GridPoint) -> bool {
    p.x >= a.x.min(b.x) && p.x <= a.x.max(b.x) && p.y >= a.y.min(b.y) && p.y <= a.y.max(b.y)
}
